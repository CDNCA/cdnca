package site

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"

	"github.com/cdnca/cdnca/services/control-api/internal/audit"
	"github.com/cdnca/cdnca/services/control-api/internal/cnameallocation"
	"github.com/cdnca/cdnca/services/control-api/internal/domaintrust"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type CNAMEOptions struct {
	Domains          []string `json:"domains"`
	AllowCustomLabel bool     `json:"allow_custom_label"`
	FollowsPackage   bool     `json:"follows_package"`
}

var ErrCNAMEDomainUnavailable = errors.New("CNAME domain is no longer available for this site")

type ChangeCNAMERequest struct {
	ID               uuid.UUID
	ExpectedRevision int64
	Mode             string
	Domain           string
	Label            string
	IdempotencyKey   string
	RequestID        string
}

func (s *Service) GetCNAMEOptions(ctx context.Context, actor Actor, id uuid.UUID) (CNAMEOptions, error) {
	if !validActor(actor) || id == uuid.Nil {
		return CNAMEOptions{}, ErrInvalidInput
	}
	item, err := s.store.Get(ctx, actor, id)
	if err != nil {
		return CNAMEOptions{}, err
	}
	var options CNAMEOptions
	err = pgx.BeginTxFunc(ctx, s.store.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		options, err = siteCNAMEOptions(ctx, tx, actor, item.ScopeID, id)
		return err
	})
	return options, err
}

// Options come only from usable DNS zones in this site's scope.
func siteCNAMEOptions(ctx context.Context, tx pgx.Tx, actor Actor, scopeID, id uuid.UUID) (CNAMEOptions, error) {
	options := CNAMEOptions{Domains: []string{}}
	var locked bool
	err := tx.QueryRow(ctx, `SELECT locked_at IS NOT NULL FROM sites
		WHERE scope_id=$1 AND id=$2 AND deleted_at IS NULL`, scopeID, id).Scan(&locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return options, ErrNotFound
	}
	if err != nil {
		return options, err
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT lower(zone.name) FROM dns_zones zone
		JOIN dns_providers provider ON provider.scope_id=zone.scope_id AND provider.id=zone.provider_id
		WHERE zone.scope_id=$1 AND zone.status<>'failed' AND NOT zone.allocation_disabled AND provider.status<>'disabled'
		ORDER BY 1`, scopeID)
	if err != nil {
		return options, err
	}
	domains, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return options, err
	}
	for _, domain := range domains {
		if _, blocked, err := domaintrust.BlockedDomain(ctx, tx, []string{domain}); err != nil {
			return options, err
		} else if !blocked {
			options.Domains = append(options.Domains, domain)
		}
	}
	var canChange bool
	err = tx.QueryRow(ctx, `SELECT COALESCE(bool_or(permission.permission_name='sites.manage' OR (scope.kind='platform' AND permission.permission_name='platform.admin')),false)
		AND COALESCE(bool_or(permission.permission_name='dns.manage' OR (scope.kind='platform' AND permission.permission_name='platform.admin')),false)
		FROM access_scopes scope JOIN role_assignments assignment ON assignment.scope_id=scope.id AND assignment.user_id=$2
		JOIN role_permissions permission ON permission.role_id=assignment.role_id
		WHERE scope.id=$1 AND scope.kind=$3 AND (scope.kind='platform' OR scope.id=$4)`,
		actor.ScopeID, actor.UserID, actor.ScopeKind, scopeID).Scan(&canChange)
	options.AllowCustomLabel = canChange && !(locked && actor.ScopeKind == "tenant")
	return options, err
}

// ChangeCNAME commits the selected domain, name and intent together. The last
// working CNAME remains usable until the normal DNS worker confirms the new one.
func (s *Service) ChangeCNAME(ctx context.Context, actor Actor, request ChangeCNAMERequest) (WriteResult, error) {
	request.Domain = strings.ToLower(strings.TrimSpace(request.Domain))
	request.Label = strings.ToLower(strings.TrimSpace(request.Label))
	if !validActor(actor) || request.ID == uuid.Nil || request.ExpectedRevision < 1 ||
		!validWriteMetadata(request.IdempotencyKey, request.RequestID) || request.Domain == "" || len(request.Domain) > 253 {
		return WriteResult{}, ErrInvalidInput
	}
	switch request.Mode {
	case "random":
		if request.Label != "" {
			return WriteResult{}, ErrInvalidInput
		}
	case "specified":
		if request.Label == "" {
			return WriteResult{}, cnameallocation.ErrLabelInvalid
		}
		if err := cnameallocation.ValidateLabel(request.Label); err != nil {
			return WriteResult{}, err
		}
	default:
		return WriteResult{}, ErrInvalidInput
	}
	digest, err := digestRequest(struct {
		Section             string
		ID                  uuid.UUID
		Revision            int64
		Mode, Domain, Label string
	}{"cname", request.ID, request.ExpectedRevision, request.Mode, request.Domain, request.Label})
	if err != nil {
		return WriteResult{}, err
	}
	var result WriteResult
	err = pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		scopeID, err := mutationTargetScope(ctx, tx, actor, request.ID)
		if err != nil {
			return err
		}
		if err := authorizeAutomaticMutation(ctx, tx, actor, scopeID); err != nil {
			return err
		}
		if actor.ScopeKind == "platform" {
			if err := s.store.requireCNAMELabelActor(ctx, tx, actor); err != nil {
				return err
			}
		}
		if err := lockEdgeConfigurationScope(ctx, tx, scopeID); err != nil {
			return err
		}
		_, deleted, _, locked, revision, err := s.store.lockSite(ctx, tx, actor, request.ID)
		if err != nil {
			return err
		}
		if deleted {
			return ErrNotFound
		}
		if locked && actor.ScopeKind == "tenant" {
			return ErrLocked
		}
		options, err := siteCNAMEOptions(ctx, tx, actor, scopeID, request.ID)
		if err != nil {
			return err
		}
		if !options.AllowCustomLabel {
			return ErrPermissionDenied
		}
		stored, found, err := s.store.findWrite(ctx, tx, actor.UserID, "site.update", request.IdempotencyKey, digest)
		if err != nil {
			return err
		}
		if found {
			result.Replayed = true
			return decodeStoredSite(stored.ResponseBody, &result.Site)
		}
		if revision != request.ExpectedRevision {
			return ErrRevisionConflict
		}
		if !slices.Contains(options.Domains, request.Domain) {
			return ErrCNAMEDomainUnavailable
		}
		// Lock the chosen authority against concurrent disable/delete after the
		// options check. Allocation repeats these checks when the job runs.
		var zoneID uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT zone.id FROM dns_zones zone JOIN dns_providers provider
			ON provider.scope_id=zone.scope_id AND provider.id=zone.provider_id
			WHERE zone.scope_id=$1 AND lower(zone.name)=$2 AND zone.status<>'failed'
			AND NOT zone.allocation_disabled AND provider.status<>'disabled' FOR SHARE OF zone,provider`,
			scopeID, request.Domain).Scan(&zoneID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrCNAMEDomainUnavailable
			}
			return err
		}
		if request.Label != "" {
			if taken, err := cnameLabelTaken(ctx, tx, request.Label, request.ID); err != nil {
				return err
			} else if taken {
				return cnameallocation.ErrLabelTaken
			}
		}
		if _, err := s.store.claimWrite(ctx, tx, actor.UserID, scopeID, "site.update", request.IdempotencyKey, digest); err != nil {
			return err
		}
		var tenantID uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT tenant_id FROM access_scopes WHERE id=$1`, scopeID).Scan(&tenantID); err != nil {
			return err
		}
		now := s.store.now().UTC()
		intentDigest := sha256.Sum256(append(digest[:], []byte(request.RequestID)...))
		intent := cnameWriteIntent{tenantID: tenantID, scopeID: scopeID, jobID: uuid.New(), siteID: request.ID,
			actorScopeID: actor.ScopeID, actorUserID: actor.UserID, actorSessionID: actor.SessionID,
			mode: "site", domain: request.Domain, idempotencyKey: hex.EncodeToString(intentDigest[:]),
			requestID: cnameallocation.RelabelRequestPrefix + request.RequestID, traceID: request.RequestID,
			expectedSiteRevision: revision + 1, regenerate: true, digest: intentDigest}
		if err := insertCNAMEIntentJob(ctx, tx, intent, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE sites SET cname_custom_label=NULLIF($3,''),cname_mode='site',cname_domain=$4,cname_hostname2='',
			cname_state='pending',cname_task_id=$2,cname_current_revision=COALESCE(cname_current_revision,0)+1,
			revision=revision+1,updated_at=$5,updated_by_user_id=$6 WHERE id=$1`,
			request.ID, intent.jobID, request.Label, request.Domain, now, actor.UserID); err != nil {
			return err
		}
		if err := insertCNAMEIntentFact(ctx, tx, intent, now); err != nil {
			return err
		}
		result.Site, err = selectSite(ctx, tx, request.ID)
		if err != nil {
			return err
		}
		if err := s.store.auditor.Append(ctx, tx, audit.Event{ScopeID: scopeID, ActorUserID: &actor.UserID,
			Action: "site.update", ResourceType: "site", ResourceID: request.ID.String(), RequestID: request.RequestID,
			Result: "success", Payload: map[string]any{"section": "cname", "selection_mode": request.Mode,
				"cname_domain": request.Domain, "label": request.Label, "version": result.Site.Revision}}); err != nil {
			return err
		}
		return s.store.completeWrite(ctx, tx, actor.UserID, "site.update", request.IdempotencyKey, request.ID, 200, result.Site)
	})
	if err != nil {
		return WriteResult{}, claimSuspendedError(err)
	}
	redact(&result.Site, actor.ScopeKind)
	return result, nil
}
