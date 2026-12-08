//go:build integration

package controlupgrade

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Matrix INSERTs roll back; only each final failed receipt advances its signed command.
func TestFailedStatusVersionsPostgres(t *testing.T) {
	pool, store, identity, plan, command, publishedAt := terminalStatusPersistenceFixture(t)
	config := pool.Config()
	config.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	config.MaxConns = 1
	migrator, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	defer migrator.Close()
	definition := func() string {
		t.Helper()
		var text string
		if err := pool.QueryRow(t.Context(), `SELECT pg_get_functiondef('validate_control_upgrade_status_semantics_105()'::regprocedure)`).Scan(&text); err != nil {
			t.Fatal(err)
		}
		return text
	}
	updated := definition()
	check := func(t *testing.T, latest bool) {
		source, target := plan.CurrentVersion, plan.TargetVersion
		if command.Action == "rollback" {
			source, target = target, source
		}
		for _, schema := range []string{EdgeUpgradeStatusSchemaV1, EdgeUpgradeStatusSchemaV2} {
			for _, test := range failedStatusVersionCases(source, target) {
				t.Run(schema+"/"+test.name, func(t *testing.T) {
					receipt := failedVersionStatus(t, command, publishedAt, schema, test)
					if latest {
						_, replayed, err := store.PrepareRolloutStatus(t.Context(), identity, receipt)
						if (err == nil && !replayed) != test.want {
							t.Fatalf("runtime %s/%s: %v, want accepted=%v", test.current, test.previous, err, test.want)
						}
					}
					want := test.want
					if !latest {
						want = test.want && (test.name == "unchanged" || command.Action == "rollback" && test.name == "restored source")
					}
					digest, err := hex.DecodeString(receipt.CommandSHA256)
					if err != nil {
						t.Fatal(err)
					}
					tx, err := pool.Begin(t.Context())
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = tx.Rollback(t.Context()) }()
					err = insertRolloutStatusTx(t.Context(), tx, identity, receipt, rolloutStatusContext{
						Command: command, CommandPayloadDigest: digest, CommandState: "acknowledged", TransactionNow: time.Now()})
					if (err == nil) != want {
						t.Fatalf("SQL %s/%s: %v, want accepted=%v", test.current, test.previous, err, want)
					}
				})
			}
		}
	}
	for _, action := range []string{"upgrade", "rollback"} {
		if command.Action != action {
			t.Fatalf("command action=%q, want %q", command.Action, action)
		}
		t.Run(action+"716", func(t *testing.T) { check(t, true) })
		if err := database.Migrate(t.Context(), migrator, "down"); err != nil {
			t.Fatal(err)
		}
		if definition() == updated {
			t.Fatal("716 down did not restore the prior function")
		}
		t.Run(action+"715", func(t *testing.T) { check(t, false) })
		if err := database.Migrate(t.Context(), migrator, "up"); err != nil || definition() != updated {
			t.Fatalf("716 up did not restore the updated function: %v", err)
		}
		t.Run(action+"716-reapplied", func(t *testing.T) { check(t, true) })
		source, target := plan.CurrentVersion, plan.TargetVersion
		if action == "rollback" {
			source, target = target, source
		}
		receipt := failedVersionStatus(t, command, publishedAt, EdgeUpgradeStatusSchemaV2,
			failedStatusVersionCase{current: source, previous: target, transaction: "txn-terminal-status", code: "INSTALLER_ROLLED_BACK", alert: true, want: true})
		prepared, replayed, err := store.PrepareRolloutStatus(t.Context(), identity, receipt)
		if err != nil || replayed || prepared.Health.Success || prepared.Health.ActiveEvidence != nil {
			t.Fatalf("prepare failure = (%+v,%v,%v)", prepared.Health, replayed, err)
		}
		commands, outbox := rolloutStatusDispatchFixtures(t, identity, prepared.Plan, prepared.Health, prepared.Dispatches)
		if replayed, err := store.FinalizeRolloutStatus(t.Context(), prepared, commands, outbox); err != nil || replayed {
			t.Fatalf("finalize failure = (%v,%v)", replayed, err)
		}
		if _, replayed, err := store.PrepareRolloutStatus(t.Context(), identity, receipt); err != nil || !replayed {
			t.Fatalf("failure replay = (%v,%v)", replayed, err)
		}
		changed := receipt
		var payload rolloutStatusPayload
		if err := json.Unmarshal(changed.StatusBytes, &payload); err != nil {
			t.Fatal(err)
		}
		payload.PreviousVersion = ""
		changed.StatusBytes = mustJSONRollout(t, payload)
		changed.StatusSHA256 = digestRolloutWireBytes(changed.StatusBytes)
		if _, _, err := store.PrepareRolloutStatus(t.Context(), identity, changed); !errors.Is(err, ErrPlanIdempotencyConflict) {
			t.Fatalf("rewritten failure = %v", err)
		}
		if action == "rollback" {
			var snapshot, digest []byte
			if err := pool.QueryRow(t.Context(), `SELECT canonical_snapshot_bytes,canonical_snapshot_sha256 FROM control_upgrade_rollout_plans WHERE id=$1`, plan.ID).Scan(&snapshot, &digest); err != nil {
				t.Fatal(err)
			}
			final, _, err := decodeRolloutPlan(snapshot, digest)
			if err != nil || final.State != PlanFailed || final.NodeStates[command.NodeID] != NodeFailed {
				t.Fatalf("final plan=%s node=%s err=%v", final.State, final.NodeStates[command.NodeID], err)
			}
			break
		}
		if len(commands) != 1 || commands[0].Action != "rollback" {
			t.Fatalf("rollback commands=%+v", commands)
		}
		command = commands[0]
		claims, err := store.ClaimOutbox(t.Context(), "failed-versions-rollback", time.Now(), time.Minute, 1)
		if err != nil || len(claims) != 1 {
			t.Fatalf("claim rollback = (%+v,%v)", claims, err)
		}
		if err := store.SettleOutbox(t.Context(), RolloutOutboxSettlement{OutboxID: command.ID,
			ClaimToken: claims[0].ClaimToken, PayloadSHA256: claims[0].Message.PayloadSHA256,
			Disposition: RolloutOutboxPublished, PublishedStream: upgradeCommandStream, PublishedSequence: 102}); err != nil {
			t.Fatal(err)
		}
		if err := pool.QueryRow(t.Context(), `SELECT published_at FROM control_upgrade_node_commands WHERE command_id=$1`, command.ID).Scan(&publishedAt); err != nil {
			t.Fatal(err)
		}
		for index, state := range []string{"accepted", "claimed", "installing"} {
			status := agentRolloutStatus(t, command, uint64(index+1), state, nodeID(970+index), "txn-terminal-status", publishedAt.Add(time.Duration(index+1)*time.Second))
			if replayed, err := store.RecordStatus(t.Context(), identity, status); err != nil || replayed {
				t.Fatalf("record rollback %s = (%v,%v)", state, replayed, err)
			}
		}
	}
}

func failedVersionStatus(t *testing.T, command RolloutNodeCommand, publishedAt time.Time,
	schema string, test failedStatusVersionCase) RolloutStatusReceipt {
	t.Helper()
	receipt := agentRolloutStatus(t, command, 4, "failed", derivedPlanID(command.ID, "failed-versions", "4"),
		"txn-terminal-status", publishedAt.Add(4*time.Second))
	var payload rolloutStatusPayload
	if err := json.Unmarshal(receipt.StatusBytes, &payload); err != nil {
		t.Fatal(err)
	}
	payload.Schema, payload.CurrentVersion, payload.PreviousVersion = schema, test.current, test.previous
	payload.InstallerTransactionID, payload.ErrorCode, payload.AlertRequired = test.transaction, test.code, test.alert
	receipt.Schema = schema
	receipt.StatusBytes = mustJSONRollout(t, payload)
	receipt.StatusSHA256 = digestRolloutWireBytes(receipt.StatusBytes)
	return receipt
}
