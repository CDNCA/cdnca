package site

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/certificateasset"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsacme"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type AutoCertificateWorker struct {
	store  *Store
	orders *dnsacme.Service
	assets *certificateasset.Store
}

func (s *Service) NewAutoCertificateWorker(orders *dnsacme.Service, assets *certificateasset.Store) *AutoCertificateWorker {
	return &AutoCertificateWorker{store: s.store, orders: orders, assets: assets}
}

func (w *AutoCertificateWorker) Run(ctx context.Context) error {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		for range 10 {
			handled, err := w.RunOnce(ctx)
			if err != nil && ctx.Err() == nil {
				slog.Warn("site automatic certificate check failed")
				break
			}
			if !handled {
				break
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

type siteCertificateTask struct {
	Actor
	id, siteID, lease, orderID            uuid.UUID
	revision, userRev, tenantRev, binding int64
	state                                 string
	domains                               []string
	expired, canDNS, needDNS              bool
}

// next_check_at doubles as the expiring lease. A lost lease cannot advance a
// newer generation; a crash reuses the order and binding idempotency keys.
func (w *AutoCertificateWorker) RunOnce(ctx context.Context) (bool, error) {
	t := siteCertificateTask{lease: uuid.New()}
	t.ScopeKind = "tenant"
	err := w.store.pool.QueryRow(ctx, `WITH due AS (
  SELECT scope_id,site_id FROM site_auto_certificate_tasks WHERE state IN ('queued','issuing','publishing')
   AND next_check_at<=statement_timestamp() ORDER BY next_check_at,site_id LIMIT 1 FOR UPDATE SKIP LOCKED
 ) UPDATE site_auto_certificate_tasks task SET lease_id=$1,next_check_at=statement_timestamp()+interval '2 minutes'
  FROM due WHERE task.scope_id=due.scope_id AND task.site_id=due.site_id
  RETURNING task.scope_id,task.site_id,task.generation,task.site_revision,task.actor_user_id,
    COALESCE(task.actor_session_id,'00000000-0000-0000-0000-000000000000'),task.actor_revision,task.tenant_revision,
    task.domains,task.expected_binding_revision,task.state,COALESCE(task.order_id,'00000000-0000-0000-0000-000000000000'),
    task.deadline_at<=statement_timestamp()`, t.lease).Scan(&t.ScopeID, &t.siteID, &t.id, &t.revision, &t.UserID, &t.SessionID, &t.userRev, &t.tenantRev, &t.domains, &t.binding, &t.state, &t.orderID, &t.expired)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	stepCtx, cancel := context.WithTimeout(ctx, 100*time.Second)
	defer cancel()
	code, err := w.advance(stepCtx, &t)
	if err != nil {
		code = siteCertificateFailure(err)
	}
	if code != "" {
		t.state = "failed"
	}
	_, saveErr := w.store.pool.Exec(ctx, `UPDATE site_auto_certificate_tasks SET state=$3,failure_code=NULLIF($4,''),
   order_id=NULLIF($5::uuid,'00000000-0000-0000-0000-000000000000'),lease_id=NULL,next_check_at=statement_timestamp()+interval '10 seconds'
   WHERE generation=$1 AND lease_id=$2`, t.id, t.lease, t.state, code, t.orderID)
	return true, saveErr
}

func (t *siteCertificateTask) recheck(ctx context.Context, tx pgx.Tx) error {
	if err := authorizeAutomaticMutation(ctx, tx, t.Actor, t.ScopeID); err != nil {
		return err
	}
	userRev, tenantRev, dns, err := certificateGrants(ctx, tx, t.Actor)
	if err != nil {
		return err
	}
	if userRev != t.userRev || tenantRev != t.tenantRev || t.needDNS && !dns {
		return ErrPermissionDenied
	}
	t.canDNS = dns
	var current bool
	err = tx.QueryRow(ctx, `SELECT true FROM sites s JOIN site_auto_certificate_tasks t ON t.scope_id=s.scope_id AND t.site_id=s.id
   WHERE s.scope_id=$1 AND s.id=$2 AND s.revision=$3 AND s.deleted_at IS NULL AND s.locked_at IS NULL
   AND s.enabled AND s.https_enabled AND s.status='active' AND t.generation=$4 AND t.lease_id=$5
   AND t.next_check_at>statement_timestamp() AND t.deadline_at>statement_timestamp() FOR SHARE OF s,t`,
		t.ScopeID, t.siteID, t.revision, t.id, t.lease).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrRevisionConflict
	}
	return err
}

func (w *AutoCertificateWorker) advance(ctx context.Context, t *siteCertificateTask) (string, error) {
	if t.expired {
		return "timeout", nil
	}
	if err := pgx.BeginFunc(ctx, w.store.pool, func(tx pgx.Tx) error { return t.recheck(ctx, tx) }); err != nil {
		return "", err
	}
	// This read also finds a binding committed just before a worker crash.
	var revision int64
	var state, requestID string
	err := w.store.pool.QueryRow(ctx, `SELECT b.sequence,b.request_id,COALESCE((SELECT f.state FROM certificate_publication_intent_state_facts f
   WHERE f.tenant_scope_id=b.tenant_scope_id AND f.site_id=b.site_id AND f.binding_revision=b.sequence ORDER BY f.sequence DESC LIMIT 1),'')
   FROM certificate_site_binding_facts b WHERE b.tenant_scope_id=$1 AND b.site_id=$2 ORDER BY b.sequence DESC LIMIT 1`, t.ScopeID, t.siteID).Scan(&revision, &requestID, &state)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	bindKey := "auto-bind-" + t.id.String()
	if revision != t.binding || t.state == "publishing" {
		if requestID != bindKey {
			return "site_changed", nil
		}
		switch state {
		case "succeeded":
			t.state = "ready"
		case "permanent_failed", "":
			return "delivery_failed", nil
		default:
			t.state = "publishing"
		}
		return "", nil
	}
	var asset, version uuid.UUID
	if t.orderID != uuid.Nil {
		var orderState, reason string
		err = w.store.pool.QueryRow(ctx, `SELECT status,COALESCE(failure_code,''),COALESCE(issued_asset_id,'00000000-0000-0000-0000-000000000000'),
    COALESCE(issued_asset_version_id,'00000000-0000-0000-0000-000000000000') FROM certificate_orders WHERE scope_id=$1 AND id=$2`, t.ScopeID, t.orderID).Scan(&orderState, &reason, &asset, &version)
		if err != nil {
			return "", err
		}
		switch orderState {
		case "pending", "validating", "issuing":
			return "", nil
		case "failed", "revoked":
			return issuanceFailure(reason), nil
		}
		if asset == uuid.Nil || version == uuid.Nil {
			return "issuance_failed", nil
		}
	} else {
		// Reuse active tenant assets or an issued default awaiting its first bind.
		err = w.store.pool.QueryRow(ctx, `SELECT a.id,v.id FROM certificate_assets a
    JOIN certificate_asset_versions v ON v.tenant_scope_id=a.tenant_scope_id AND v.asset_id=a.id
    WHERE a.tenant_scope_id=$1 AND NOT a.disabled AND a.deleted_at IS NULL
      AND v.not_before<=statement_timestamp() AND v.not_after>statement_timestamp()
      AND NOT EXISTS(SELECT FROM certificate_asset_revocation_facts r WHERE r.tenant_scope_id=$1 AND r.asset_id=a.id AND r.version_id=v.id)
      AND v.id=COALESCE((SELECT version_id FROM certificate_asset_activation_facts WHERE tenant_scope_id=$1 AND asset_id=a.id ORDER BY sequence DESC LIMIT 1),
        (SELECT id FROM certificate_asset_versions WHERE tenant_scope_id=$1 AND asset_id=a.id ORDER BY version LIMIT 1))
      AND NOT EXISTS(SELECT FROM unnest($2::text[]) d WHERE NOT(d=ANY(v.sans) OR certificate_asset_domain_covered(v.sans,d)))
    ORDER BY v.not_after DESC,a.id LIMIT 1`, t.ScopeID, t.domains).Scan(&asset, &version)
		if errors.Is(err, pgx.ErrNoRows) {
			return w.order(ctx, t)
		}
		if err != nil {
			return "", err
		}
	}
	_, err = w.assets.Bind(ctx, certificateasset.Actor{UserID: t.UserID, ScopeID: t.ScopeID, ScopeKind: "tenant", SessionID: t.SessionID}, certificateasset.BindRequest{
		TenantScopeID: t.ScopeID, SiteID: t.siteID, AssetID: asset, VersionID: version, ExpectedRevision: t.binding, Default: true,
		IdempotencyKey: bindKey, RequestID: bindKey, CheckSiteTask: t.recheck})
	if err != nil {
		if errors.Is(err, certificateasset.ErrRevisionConflict) {
			return "site_changed", nil
		}
		return "binding_failed", nil
	}
	t.state = "publishing"
	return "", nil
}

// A manual bind locks the same site. Read its latest revision after taking
// that lock, including on the second transaction after remote zone discovery.
func (t *siteCertificateTask) recheckOrder(ctx context.Context, tx pgx.Tx) error {
	if err := t.recheck(ctx, tx); err != nil {
		return err
	}
	var revision int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE(max(sequence),0) FROM certificate_site_binding_facts
		WHERE tenant_scope_id=$1 AND site_id=$2`, t.ScopeID, t.siteID).Scan(&revision); err != nil {
		return err
	}
	if revision != t.binding {
		return ErrRevisionConflict
	}
	return nil
}

func (w *AutoCertificateWorker) order(ctx context.Context, t *siteCertificateTask) (string, error) {
	actor := dnsacme.Actor{ScopeID: t.ScopeID, UserID: t.UserID, ScopeKind: "tenant"}
	key := "auto-order-" + t.id.String()
	request := dnsacme.CreateOrderRequest{TargetScopeID: t.ScopeID, Domains: t.domains, AutoRenew: true,
		IdempotencyKey: key, RequestID: key, CheckSiteTask: t.recheckOrder}
	if t.canDNS {
		// Prefer an exact stored covering zone. Otherwise let the regular DNS-01
		// code discover the zone (#14), without copying credentials to this worker.
		rows, err := w.store.pool.Query(ctx, `SELECT p.id FROM dns_providers p WHERE p.scope_id=$1 AND p.status='verified'
    AND NOT p.credential_revoked AND p.managed_by='tenant' AND p.id<>$2
    ORDER BY (SELECT max(length(z.name)) FROM dns_zones z WHERE z.scope_id=p.scope_id AND z.provider_id=p.id
      AND NOT EXISTS(SELECT FROM unnest($3::text[]) d WHERE NOT (d=z.name OR right(d,length(z.name)+1)='.'||z.name))) DESC NULLS LAST,p.id LIMIT 7`,
			t.ScopeID, dnsacme.PlatformProviderCopyID(t.ScopeID), t.domains)
		if err != nil {
			return "", err
		}
		providers, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return "", err
		}
		t.needDNS = true
		request.ChallengeType = "dns-01"
		request.CanManageDNS = true
		for i, id := range providers {
			if i == 6 {
				return "dns_selection_required", nil
			}
			request.DNSProviderID = &id
			order, err := w.orders.CreateOrder(ctx, actor, request)
			if errors.Is(err, dnsacme.ErrDNSZoneUnavailable) {
				continue
			}
			if err != nil {
				return "", err
			}
			t.orderID, t.state = order.ID, "issuing"
			return "", nil
		}
	}
	for _, d := range t.domains {
		if strings.HasPrefix(d, "*.") {
			return "dns_required", nil
		}
	}
	t.needDNS = false
	request.CanManageDNS = false
	request.DNSProviderID = nil
	request.ChallengeType = "http-01"
	order, err := w.orders.CreateOrder(ctx, actor, request)
	if err != nil {
		return "", err
	}
	t.orderID, t.state = order.ID, "issuing"
	return "", nil
}

func siteCertificateFailure(err error) string {
	switch {
	case errors.Is(err, ErrPermissionDenied), errors.Is(err, dnsacme.ErrPermissionDenied):
		return "authorization_expired"
	case errors.Is(err, ErrRevisionConflict):
		return "site_changed"
	case errors.Is(err, dnsacme.ErrOrderInFlight):
		return "order_in_progress"
	case errors.Is(err, dnsacme.ErrHTTP01NotServing):
		return "http_not_ready"
	case errors.Is(err, dnsacme.ErrProviderDisabled), errors.Is(err, dnsacme.ErrCredentialUnavailable), errors.Is(err, dnsacme.ErrProviderCredentialsInvalid):
		return "dns_required"
	case errors.Is(err, dnsacme.ErrIssuerUnavailable):
		return "issuer_unavailable"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	default:
		return "request_failed"
	}
}

func issuanceFailure(code string) string {
	switch {
	case strings.Contains(code, "propagation"):
		return "propagation_failed"
	case strings.Contains(code, "challenge_publish"), strings.Contains(code, "dns_write"):
		return "challenge_failed"
	default:
		return "issuance_failed"
	}
}
