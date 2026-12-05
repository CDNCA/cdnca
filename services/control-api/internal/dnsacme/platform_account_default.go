package dnsacme

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SetDefaultPlatformAccount changes the account used by new CNAME domains.
// Existing domains keep their account and tenant provider identity.
func (s *Service) SetDefaultPlatformAccount(ctx context.Context, actor Actor, request PlatformAccountRequest) (PlatformConfig, error) {
	if !platformActor(actor) {
		return PlatformConfig{}, ErrPlatformOnly
	}
	if request.ExpectedRevision < 1 || !validMetadata(request.IdempotencyKey, request.RequestID) {
		return PlatformConfig{}, ErrInvalidInput
	}
	digest, err := digestRequest(struct {
		ID       uuid.UUID
		Revision int64
	}{request.ID, request.ExpectedRevision})
	if err != nil {
		return PlatformConfig{}, err
	}
	err = pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		replay, err := reserveWrite(ctx, tx, actor, actor.ScopeID, "dns.platform.account.default", request.IdempotencyKey, digest)
		if err != nil || replay != nil {
			return err
		}
		scopeID, doc, err := loadPlatformDocument(ctx, tx, true)
		if err != nil {
			return err
		}
		if _, ok := doc.source(request.ID); !ok {
			return ErrNotFound
		}
		version := doc.Revision
		if request.ID != uuid.Nil {
			for _, account := range doc.Accounts {
				if account.ID == request.ID {
					version = account.Revision
				}
			}
		}
		if version != request.ExpectedRevision {
			return ErrRevisionConflict
		}
		previous := doc.DefaultAccountID
		now := time.Now().UTC()
		doc.DefaultAccountID, doc.Revision, doc.UpdatedAt = request.ID, doc.Revision+1, &now
		if err := savePlatformDocument(ctx, tx, scopeID, doc); err != nil {
			return err
		}
		if err := s.store.appendAudit(ctx, tx, actor, actor.ScopeID, request.RequestID, "dns.platform.account.default",
			"dns_platform_account", request.ID, map[string]any{"previous_account_id": previous, "account_id": request.ID, "version": doc.Revision}); err != nil {
			return err
		}
		return completeWrite(ctx, tx, actor, "dns.platform.account.default", request.IdempotencyKey, request.ID,
			map[string]int64{"version": doc.Revision})
	})
	if err != nil {
		return PlatformConfig{}, err
	}
	return s.store.PlatformConfig(ctx)
}
