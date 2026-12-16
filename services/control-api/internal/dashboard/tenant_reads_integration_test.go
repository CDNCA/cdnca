package dashboard

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/audit"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type dashboardPermissionTx struct {
	pgx.Tx
	preflights int
}

func (tx *dashboardPermissionTx) Begin(ctx context.Context) (pgx.Tx, error) {
	tx.preflights++
	return tx.Tx.Begin(ctx)
}

func TestPostgresTenantDashboardChecksAllPermissionsWithOneSessionPreflight(t *testing.T) {
	f, cleanup := newDashboardFixture(t)
	defer cleanup()
	ctx := t.Context()
	for _, tc := range []struct {
		name        string
		permissions []string
		want        error
	}{
		{"all required", tenantReadPermissions, nil},
		{"denied among granted", []string{"billing.account.read", "nodes.read", "sites.read"}, ErrPermissionDenied},
		{"empty grant set", nil, ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := f.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			counted := &dashboardPermissionTx{Tx: tx}
			if err := f.store.authorize(ctx, counted, f.tenantActor, tc.permissions); !errors.Is(err, tc.want) {
				t.Fatalf("authorize error = %v, want %v", err, tc.want)
			}
			if len(tc.permissions) > 0 && counted.preflights != 1 {
				t.Fatalf("session preflights = %d, want 1", counted.preflights)
			}
		})
	}
}

func TestPostgresDashboardLoginSessionBelongsToSameAccountAndScope(t *testing.T) {
	f, cleanup := newDashboardFixture(t)
	defer cleanup()
	ctx := t.Context()
	actor, other := f.tenantActor, f.otherActor
	sameScope, sameUser := uuid.New(), uuid.New()
	if _, err := f.pool.Exec(ctx, `
		INSERT INTO memberships(scope_id,user_id,status,created_at)
		VALUES ($1,$4,'active',$7),($3,$2,'active',$7);
		INSERT INTO auth_sessions(id,family_id,user_id,scope_id,refresh_token_hash,source_ip,created_at,expires_at)
		VALUES ($5,$5,$4,$1,$8,'192.0.2.10',$7,$10),($6,$6,$2,$3,$9,'192.0.2.11',$7,$10);
		UPDATE auth_sessions SET source_ip='2001:db8::1' WHERE id=$11`, pgx.QueryExecModeSimpleProtocol,
		actor.ScopeID, actor.UserID, other.ScopeID, other.UserID, sameScope, sameUser,
		f.now.Add(-time.Hour), digest("same-scope"), digest("same-user"), f.now.Add(time.Hour), actor.SessionID); err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct{ name, session, source, legacy, want string }{
		{"matched", actor.SessionID.String(), "192.0.2.2", "", "2001:db8::1"},
		{"other user", sameScope.String(), "192.0.2.3", "", "192.0.2.3"},
		{"other scope", sameUser.String(), "", "", "unknown"},
		{"legacy", "", "", "192.0.2.4", "192.0.2.4"},
		{"malformed", "not-a-session", "", "192.0.2.5", "192.0.2.5"},
		{"removed", uuid.NewString(), "", "", "unknown"},
		{"audit source", "", "192.0.2.6", "", "192.0.2.6"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			when := f.now.Add(time.Duration(i-10) * time.Minute)
			if err := pgx.BeginFunc(ctx, f.pool, func(tx pgx.Tx) error {
				if err := audit.NewWithClock(f.pool, func() time.Time { return when }).Append(ctx, tx, audit.Event{
					ScopeID: actor.ScopeID, ActorUserID: &actor.UserID, Action: "auth.login", Result: "success",
					ResourceType: "session_family", ResourceID: uuid.NewString(), RequestID: uuid.NewString(),
					SourceIP: tc.source, Payload: map[string]any{"session_id": tc.session, "source_ip": tc.legacy, "geo_code": "CN"},
				}); err != nil {
					return err
				}
				profile, err := readAdminProfile(ctx, tx, actor.ScopeID, actor.UserID, f.now)
				if err == nil && (profile.LastLoginAt == nil || !profile.LastLoginAt.Equal(when) || profile.LastLoginIP != tc.want || profile.LastLoginGeo != "CN") {
					t.Errorf("login profile = %+v, want IP %s at %s", profile, tc.want, when)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
