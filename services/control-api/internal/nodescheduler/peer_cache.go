package nodescheduler

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/cdnca/cdnca/libs/edgeconfig/siteobject"
	"github.com/cdnca/cdnca/services/control-api/internal/audit"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Node peer cache of a line group (ADR 0035, migration 711): the
// group's nodes share their caches. A change bumps the source revision of
// every scope whose websites use the group (migration 711 trigger), so the
// rings reach the nodes with the scopes' next publication.

const operationGroupPeerCache = "node_scheduling.group.peer_cache"

// PeerCacheSettings is a line group's node peer cache configuration.
type PeerCacheSettings struct {
	Enabled          bool `json:"enabled"`
	ConnectTimeoutMS int  `json:"connect_timeout_ms"`
}

// DefaultPeerCacheSettings: off, 300 ms connect timeout.
func DefaultPeerCacheSettings() PeerCacheSettings {
	return PeerCacheSettings{ConnectTimeoutMS: 300}
}

func (settings PeerCacheSettings) valid() bool {
	return settings.ConnectTimeoutMS >= siteobject.MinPeerCacheConnectTimeoutMS &&
		settings.ConnectTimeoutMS <= siteobject.MaxPeerCacheConnectTimeoutMS
}

// GetPeerCache reads the configuration (defaults when never written) of a
// line group (node_scheduling.read).
func (s *Service) GetPeerCache(ctx context.Context, actor Actor, groupID uuid.UUID) (PeerCacheSettings, error) {
	if ctx == nil || actor.UserID == uuid.Nil || groupID == uuid.Nil {
		return PeerCacheSettings{}, ErrInvalidInput
	}
	var result PeerCacheSettings
	err := s.readTx(ctx, func(tx pgx.Tx) error {
		if err := s.authorizeTx(ctx, tx, actor, permissionRead, false); err != nil {
			return err
		}
		if _, err := smartGroupRevision(ctx, tx, actor.ResourceScopeID(), groupID, false); err != nil {
			return err
		}
		var err error
		result, _, err = loadPeerCacheSettings(ctx, tx, actor.ResourceScopeID(), groupID)
		return err
	})
	return result, err
}

// PutPeerCache replaces the configuration (node_scheduling.manage) and
// audits the change. idempotencyKey is bound to (group, settings): other
// settings under the same key are ErrIdempotencyConflict, and a replay
// writes nothing and returns the current settings.
func (s *Service) PutPeerCache(ctx context.Context, actor Actor, groupID uuid.UUID, settings PeerCacheSettings,
	idempotencyKey, requestID string) (PeerCacheSettings, error) {
	if ctx == nil || actor.UserID == uuid.Nil || groupID == uuid.Nil || !writeMetadataPattern.MatchString(idempotencyKey) ||
		!writeMetadataPattern.MatchString(requestID) || !settings.valid() {
		return PeerCacheSettings{}, ErrInvalidInput
	}
	if actor.ScopeKind == "platform" && actor.ResourceScopeID() != actor.ScopeID {
		return PeerCacheSettings{}, ErrPlatformWriteDenied
	}
	encoded, err := json.Marshal(settings)
	if err != nil {
		return PeerCacheSettings{}, err
	}
	digest := sha256.Sum256(append(append([]byte("cdnca.node-scheduling.group-peer-cache-request/v1\x00"), groupID[:]...), encoded...))
	now := s.now().UTC().Truncate(time.Microsecond)
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := s.authorizeTx(ctx, tx, actor, permissionManage, true); err != nil {
			return err
		}
		scopeID := actor.ResourceScopeID()
		_, replayed, err := claimWrite(ctx, tx, actor, operationGroupPeerCache, idempotencyKey, digest, groupID, now)
		if err != nil {
			return err
		}
		if _, err := smartGroupRevision(ctx, tx, scopeID, groupID, true); err != nil {
			return err
		}
		before, stored, err := loadPeerCacheSettings(ctx, tx, scopeID, groupID)
		if err != nil {
			return err
		}
		if replayed {
			settings = before
			return nil
		}
		complete := func() error {
			return completeWrite(ctx, tx, actor, operationGroupPeerCache, idempotencyKey,
				map[string]any{"group_id": groupID}, now)
		}
		if before == settings && stored {
			return complete()
		}
		if _, err := tx.Exec(ctx, `INSERT INTO node_line_group_peer_cache(tenant_scope_id,line_group_id,enabled,
				connect_timeout_ms,updated_by_user_id,updated_at)
			VALUES($1,$2,$3,$4,$5,$6)
			ON CONFLICT (tenant_scope_id,line_group_id) DO UPDATE SET enabled=EXCLUDED.enabled,
				connect_timeout_ms=EXCLUDED.connect_timeout_ms,updated_by_user_id=EXCLUDED.updated_by_user_id,
				updated_at=EXCLUDED.updated_at`,
			scopeID, groupID, settings.Enabled, settings.ConnectTimeoutMS, actor.UserID, now); err != nil {
			return fmt.Errorf("write peer cache: %w", err)
		}
		if err := s.auditor.Append(ctx, tx, audit.Event{
			ScopeID: scopeID, ActorUserID: &actor.UserID, Action: operationGroupPeerCache,
			ResourceType: "node_line_group", ResourceID: groupID.String(), RequestID: requestID, Result: "success",
			Payload: map[string]any{"changes": map[string]any{"before": before, "after": settings}},
		}); err != nil {
			return err
		}
		return complete()
	})
	return settings, err
}

// loadPeerCacheSettings: the stored settings, or the defaults (stored false).
func loadPeerCacheSettings(ctx context.Context, tx pgx.Tx, scopeID, groupID uuid.UUID) (PeerCacheSettings, bool, error) {
	settings := DefaultPeerCacheSettings()
	err := tx.QueryRow(ctx, `SELECT enabled,connect_timeout_ms FROM node_line_group_peer_cache
		WHERE tenant_scope_id=$1 AND line_group_id=$2`, scopeID, groupID).Scan(&settings.Enabled, &settings.ConnectTimeoutMS)
	if errors.Is(err, pgx.ErrNoRows) {
		return DefaultPeerCacheSettings(), false, nil
	}
	if err != nil {
		return PeerCacheSettings{}, false, fmt.Errorf("load peer cache: %w", err)
	}
	return settings, true, nil
}
