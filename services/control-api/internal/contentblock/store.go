package contentblock

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/audit"
	"github.com/cdnca/cdnca/services/control-api/internal/edgeautopublish"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Store keeps content_blocks (migration 710).
type Store struct {
	pool    *pgxpool.Pool
	auditor *audit.Log
	now     func() time.Time
}

func NewStore(pool *pgxpool.Pool, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{pool: pool, auditor: audit.NewWithClock(pool, now), now: now}
}

// siteRef is a site whose objects an item changes.
type siteRef struct{ scopeID, siteID uuid.UUID }

const itemColumns = `b.id,b.owner_scope_id,COALESCE(b.site_scope_id,'00000000-0000-0000-0000-000000000000'::uuid),b.site_id,
	COALESCE(s.domain,''),b.match,b.host,b.path,b.resource_type,b.reason,b.status,
	owner.kind='platform',COALESCE(creator.username,''),b.created_at,COALESCE(lifter.username,''),b.lifted_at,b.lift_reason,b.updated_at`

const itemJoins = ` FROM content_blocks b
	JOIN access_scopes owner ON owner.id=b.owner_scope_id
	LEFT JOIN sites s ON s.id=b.site_id
	LEFT JOIN users creator ON creator.id=b.created_by_user_id
	LEFT JOIN users lifter ON lifter.id=b.lifted_by_user_id`

func scanItem(row pgx.Row) (Item, error) {
	var item Item
	var siteID *uuid.UUID
	if err := row.Scan(&item.ID, &item.ownerScopeID, &item.siteScopeID, &siteID, &item.SiteDomain, &item.Match, &item.Host,
		&item.Path, &item.ResourceType, &item.Reason, &item.Status, &item.Platform, &item.CreatedBy, &item.CreatedAt,
		&item.LiftedBy, &item.LiftedAt, &item.LiftReason, &item.UpdatedAt); err != nil {
		return Item{}, err
	}
	item.SiteID = siteID
	return item, nil
}

// readOnly: a tenant only changes its own items.
func readOnly(actor Actor, item Item) bool {
	return !actor.platform() && item.ownerScopeID != actor.ScopeID
}

// List: a platform actor sees every item; a tenant the items of its sites
// (an administrator's among them, read only) and the platform's items
// whose host one of its sites serves (read only).
func (s *Store) List(ctx context.Context, actor Actor, filter ListFilter) (ListResult, error) {
	where := []string{"TRUE"}
	args := []any{}
	arg := func(value any) string {
		args = append(args, value)
		return fmt.Sprintf("$%d", len(args))
	}
	if !actor.platform() {
		scope := arg(actor.ScopeID)
		where = append(where, `(b.site_scope_id=`+scope+` OR (b.site_id IS NULL AND EXISTS (SELECT 1 FROM site_domain_active active
			JOIN sites served ON served.id=active.site_id AND served.deleted_at IS NULL
			WHERE active.scope_id=`+scope+` AND active.canonical_domain IN (b.host,b.wildcard_host))))`)
	}
	if filter.SiteID != nil {
		where = append(where, "b.site_id="+arg(*filter.SiteID))
	} else if filter.Global {
		where = append(where, "b.site_id IS NULL")
	}
	if filter.Status != "" {
		where = append(where, "b.status="+arg(filter.Status))
	}
	if query := strings.TrimSpace(filter.Query); query != "" {
		pattern := arg("%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToLower(query)) + "%")
		where = append(where, "(b.host LIKE "+pattern+" OR lower(b.path) LIKE "+pattern+" OR lower(b.reason) LIKE "+pattern+
			" OR lower(COALESCE(s.domain,'')) LIKE "+pattern+")")
	}
	condition := strings.Join(where, " AND ")
	var result ListResult
	if err := s.pool.QueryRow(ctx, `SELECT count(*)`+itemJoins+` WHERE `+condition, args...).Scan(&result.Total); err != nil {
		return ListResult{}, fmt.Errorf("count content blocks: %w", err)
	}
	limit, offset := arg(filter.Limit), arg(filter.Offset)
	rows, err := s.pool.Query(ctx, `SELECT `+itemColumns+itemJoins+` WHERE `+condition+
		` ORDER BY b.created_at DESC, b.id DESC LIMIT `+limit+` OFFSET `+offset, args...)
	if err != nil {
		return ListResult{}, fmt.Errorf("list content blocks: %w", err)
	}
	defer rows.Close()
	result.Items = []Item{}
	for rows.Next() {
		item, err := scanItem(rows)
		if err != nil {
			return ListResult{}, fmt.Errorf("scan content block: %w", err)
		}
		item.ReadOnly = readOnly(actor, item)
		result.Items = append(result.Items, item)
	}
	return result, rows.Err()
}

// Create inserts items in one transaction. strict: the first refusal
// fails the call (single create); else refused items are reported and the
// rest created (import).
func (s *Store) Create(ctx context.Context, actor Actor, inputs []normalized, refused []ImportError, indexes []int,
	request Request, strict bool) (ImportResult, error) {
	result := ImportResult{Created: []Item{}, Refused: refused}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		result.Created, result.Refused = result.Created[:0], refused
		touched := map[siteRef]bool{}
		auditScopes := map[uuid.UUID][]string{}
		for position, input := range inputs {
			targets, err := s.targets(ctx, tx, actor, input)
			var id uuid.UUID
			if err == nil {
				id, err = s.insert(ctx, tx, actor, input)
			}
			if err != nil {
				if strict || !refusable(err) {
					return err
				}
				result.Refused = append(result.Refused, ImportError{Index: indexes[position], Code: ErrorCode(err)})
				continue
			}
			for _, target := range targets {
				touched[target] = true
			}
			item, err := scanItem(tx.QueryRow(ctx, `SELECT `+itemColumns+itemJoins+` WHERE b.id=$1`, id))
			if err != nil {
				return fmt.Errorf("read content block: %w", err)
			}
			scope := actor.ScopeID
			if input.siteID != nil {
				scope = item.siteScopeID
			}
			auditScopes[scope] = append(auditScopes[scope], id.String())
			result.Created = append(result.Created, item)
		}
		republished, err := s.republish(ctx, tx, actor, touched, request)
		if err != nil {
			return err
		}
		action := AuditCreate
		if !strict {
			action = AuditImport
		}
		for scope, ids := range auditScopes {
			payload := map[string]any{"ip": request.SourceIP, "actor_scope_kind": actor.ScopeKind, "items": ids,
				"republished_sites": republished}
			if strict {
				item := result.Created[0]
				payload["match"], payload["host"], payload["path"], payload["resource_type"], payload["reason"] =
					item.Match, item.Host, item.Path, item.ResourceType, item.Reason
				if item.SiteID != nil {
					payload["site_id"], payload["site_domain"] = item.SiteID.String(), item.SiteDomain
				}
			}
			resource := ids[0]
			if !strict {
				resource = fmt.Sprintf("%d", len(ids))
			}
			if err := s.audit(ctx, tx, scope, actor, action, resource, request, payload); err != nil {
				return err
			}
		}
		for index := range result.Created {
			result.Created[index].Republished = republished
		}
		return nil
	})
	if err != nil {
		return ImportResult{}, err
	}
	return result, nil
}

func refusable(err error) bool {
	return errors.Is(err, ErrInvalidInput) || errors.Is(err, ErrConflict) || errors.Is(err, ErrNotFound) ||
		errors.Is(err, ErrHostNotServed) || errors.Is(err, ErrPermissionDenied)
}

// targets checks the actor may block input and returns the sites whose
// objects change: the item's site, or every live site serving a platform
// item's host (its name, or the wildcard of its parent).
func (s *Store) targets(ctx context.Context, tx pgx.Tx, actor Actor, input normalized) ([]siteRef, error) {
	if input.siteID == nil {
		if !actor.platform() {
			return nil, ErrPermissionDenied
		}
		return s.hostSites(ctx, tx, input.host)
	}
	var ref siteRef
	var lockedAt *time.Time
	var domains []string
	err := tx.QueryRow(ctx, `SELECT s.scope_id,s.id,s.locked_at,COALESCE(array_agg(active.canonical_domain)
		FILTER (WHERE active.canonical_domain IS NOT NULL),ARRAY[]::text[])
		FROM sites s LEFT JOIN site_domain_active active ON active.scope_id=s.scope_id AND active.site_id=s.id
		WHERE s.id=$1 AND s.deleted_at IS NULL GROUP BY s.scope_id,s.id,s.locked_at`, *input.siteID).
		Scan(&ref.scopeID, &ref.siteID, &lockedAt, &domains)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("read content block site: %w", err)
	}
	if !actor.platform() && ref.scopeID != actor.ScopeID {
		// another tenant's site is not found, as every site read answers
		return nil, ErrNotFound
	}
	if !actor.platform() && lockedAt != nil {
		return nil, ErrPermissionDenied
	}
	if input.host != "" && !slices.Contains(domains, input.host) && !slices.Contains(domains, wildcardOf(input.host)) {
		return nil, ErrHostNotServed
	}
	return []siteRef{ref}, nil
}

func (s *Store) hostSites(ctx context.Context, tx pgx.Tx, host string) ([]siteRef, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT active.scope_id,active.site_id FROM site_domain_active active
		JOIN sites s ON s.id=active.site_id AND s.deleted_at IS NULL
		WHERE active.canonical_domain IN ($1,$2)`, host, wildcardOf(host))
	if err != nil {
		return nil, fmt.Errorf("read sites serving content block host: %w", err)
	}
	defer rows.Close()
	result := []siteRef{}
	for rows.Next() {
		var ref siteRef
		if err := rows.Scan(&ref.scopeID, &ref.siteID); err != nil {
			return nil, fmt.Errorf("scan site serving content block host: %w", err)
		}
		result = append(result, ref)
	}
	return result, rows.Err()
}

func (s *Store) insert(ctx context.Context, tx pgx.Tx, actor Actor, input normalized) (uuid.UUID, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return uuid.Nil, err
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	command, err := tx.Exec(ctx, `INSERT INTO content_blocks(id,owner_scope_id,site_scope_id,site_id,match,host,path,resource_type,
		reason,created_by_user_id,created_at,updated_at)
		SELECT $1,$2,(SELECT scope_id FROM sites WHERE id=$3),$3,$4,$5,$6,$7,$8,$9,$10,$10
		ON CONFLICT DO NOTHING`, id, actor.ScopeID, input.siteID, input.match, input.host, input.path,
		input.resourceType, input.reason, actor.UserID, now)
	if err != nil {
		return uuid.Nil, fmt.Errorf("insert content block: %w", err)
	}
	if command.RowsAffected() != 1 {
		return uuid.Nil, ErrConflict
	}
	return id, nil
}

// Change lifts (lift true) or deletes an item. A tenant changes only its
// own items; deleting a lifted item republishes nothing.
func (s *Store) Change(ctx context.Context, actor Actor, id uuid.UUID, lift bool, liftReason string, request Request) (Item, error) {
	var result Item
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		item, err := scanItem(tx.QueryRow(ctx, `SELECT `+itemColumns+itemJoins+` WHERE b.id=$1`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("read content block: %w", err)
		}
		if !actor.platform() && item.siteScopeID != actor.ScopeID {
			return ErrNotFound
		}
		if readOnly(actor, item) {
			return ErrPermissionDenied
		}
		if lift && item.Status != StatusActive {
			return ErrAlreadyLifted
		}
		var targets []siteRef
		if item.Status == StatusActive {
			if item.SiteID != nil {
				targets = []siteRef{{scopeID: item.siteScopeID, siteID: *item.SiteID}}
			} else if targets, err = s.hostSites(ctx, tx, item.Host); err != nil {
				return err
			}
		}
		now := s.now().UTC().Truncate(time.Microsecond)
		action := AuditDelete
		if lift {
			action = AuditLift
			_, err = tx.Exec(ctx, `UPDATE content_blocks SET status='lifted',lifted_by_user_id=$2,lifted_at=$3,lift_reason=$4,updated_at=$3
				WHERE id=$1 AND status='active'`, id, actor.UserID, now, liftReason)
		} else {
			_, err = tx.Exec(ctx, `DELETE FROM content_blocks WHERE id=$1`, id)
		}
		if err != nil {
			return fmt.Errorf("change content block: %w", err)
		}
		touched := map[siteRef]bool{}
		for _, target := range targets {
			touched[target] = true
		}
		republished, err := s.republish(ctx, tx, actor, touched, request)
		if err != nil {
			return err
		}
		scope := actor.ScopeID
		if item.SiteID != nil {
			scope = item.siteScopeID
		}
		payload := map[string]any{"ip": request.SourceIP, "actor_scope_kind": actor.ScopeKind, "match": item.Match,
			"host": item.Host, "path": item.Path, "resource_type": item.ResourceType, "republished_sites": republished}
		if item.SiteID != nil {
			payload["site_id"], payload["site_domain"] = item.SiteID.String(), item.SiteDomain
		}
		if lift {
			payload["lift_reason"] = liftReason
		}
		if err := s.audit(ctx, tx, scope, actor, action, id.String(), request, payload); err != nil {
			return err
		}
		if lift {
			if result, err = scanItem(tx.QueryRow(ctx, `SELECT `+itemColumns+itemJoins+` WHERE b.id=$1`, id)); err != nil {
				return fmt.Errorf("read content block: %w", err)
			}
		} else {
			result = item
		}
		result.Republished = republished
		return nil
	})
	return result, err
}

// republish advances the revision of every touched site and queues one
// publication per automatic scope. Lock order: configuration scopes (sorted)
// before the site rows, as every site setting write.
func (s *Store) republish(ctx context.Context, tx pgx.Tx, actor Actor, touched map[siteRef]bool, request Request) (int, error) {
	refs := make([]siteRef, 0, len(touched))
	for ref := range touched {
		refs = append(refs, ref)
	}
	slices.SortFunc(refs, func(a, b siteRef) int {
		if c := strings.Compare(a.scopeID.String(), b.scopeID.String()); c != 0 {
			return c
		}
		return strings.Compare(a.siteID.String(), b.siteID.String())
	})
	now := s.now().UTC().Truncate(time.Microsecond)
	requestID := request.RequestID
	if requestID == "" {
		requestID = "content-block"
	}
	count := 0
	for index, ref := range refs {
		first := index == 0 || refs[index-1].scopeID != ref.scopeID
		if first {
			if _, err := tx.Exec(ctx, `INSERT INTO edge_configuration_scopes(scope_id,source_revision,updated_at)
				VALUES($1,1,clock_timestamp()) ON CONFLICT(scope_id) DO NOTHING`, ref.scopeID); err != nil {
				return 0, fmt.Errorf("lock content block scope: %w", err)
			}
			if _, err := tx.Exec(ctx, `SELECT 1 FROM edge_configuration_scopes WHERE scope_id=$1 FOR UPDATE`, ref.scopeID); err != nil {
				return 0, fmt.Errorf("lock content block scope: %w", err)
			}
		}
		command, err := tx.Exec(ctx, `UPDATE sites SET revision=revision+1,updated_by_user_id=$3,updated_at=$4
			WHERE id=$1 AND scope_id=$2 AND deleted_at IS NULL`, ref.siteID, ref.scopeID, actor.UserID, now)
		if err != nil {
			return 0, fmt.Errorf("advance content block site revision: %w", err)
		}
		if command.RowsAffected() == 0 {
			continue
		}
		count++
		last := index == len(refs)-1 || refs[index+1].scopeID != ref.scopeID
		if last {
			// one request per scope: it publishes the scope's current rows
			if _, err := edgeautopublish.EnqueueSiteSettingTx(ctx, tx, ref.scopeID, ref.siteID, requestID); err != nil {
				return 0, err
			}
		}
	}
	return count, nil
}

func (s *Store) audit(ctx context.Context, tx pgx.Tx, scope uuid.UUID, actor Actor, action, resource string,
	request Request, payload map[string]any) error {
	return s.auditor.Append(ctx, tx, audit.Event{
		ScopeID: scope, ActorUserID: &actor.UserID, Action: action, ResourceType: "content_block",
		ResourceID: resource, RequestID: request.RequestID, Result: "success", Payload: payload,
	})
}

// ErrorCode is the API error code of err.
func ErrorCode(err error) string {
	switch {
	case errors.Is(err, ErrInvalidInput):
		return "validation_error"
	case errors.Is(err, ErrNotFound):
		return "not_found"
	case errors.Is(err, ErrConflict):
		return "content_block_exists"
	case errors.Is(err, ErrHostNotServed):
		return "content_block_host_not_served"
	case errors.Is(err, ErrPermissionDenied):
		return "permission_denied"
	case errors.Is(err, ErrAlreadyLifted):
		return "content_block_lifted"
	}
	return "internal_error"
}
