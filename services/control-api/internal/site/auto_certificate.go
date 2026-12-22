package site

import (
	"context"
	"errors"
	"slices"

	"github.com/cdnca/cdnca/services/control-api/internal/certificateasset"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// AutoCertificateStatus contains no provider, proof, token or raw CA response.
type AutoCertificateStatus struct {
	State       string `json:"state"`
	FailureCode string `json:"failure_code,omitempty"`
}

// The same certificate store is used to register the worker at startup.
func (s *Service) AutoCertificateAvailable() bool {
	if s == nil || s.store == nil {
		return false
	}
	assets, ok := s.store.certificates.(*certificateasset.Store)
	return ok && assets != nil
}

func (s *Service) AutoCertificateStatus(ctx context.Context, scopeID, siteID uuid.UUID) (*AutoCertificateStatus, error) {
	var out AutoCertificateStatus
	err := s.store.pool.QueryRow(ctx, `SELECT state,COALESCE(failure_code,'') FROM site_auto_certificate_tasks WHERE scope_id=$1 AND site_id=$2`, scopeID, siteID).Scan(&out.State, &out.FailureCode)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// Called while holding the IAM and site locks, both when queuing and before
// every side effect. The session id is a reference, never a login credential.
func certificateGrants(ctx context.Context, tx pgx.Tx, actor Actor) (userRev, tenantRev int64, dns bool, err error) {
	if actor.ScopeKind != "tenant" || actor.SessionID == uuid.Nil {
		return 0, 0, false, ErrPermissionDenied
	}
	err = tx.QueryRow(ctx, `WITH permissions AS (SELECT permission_name FROM custom_rbac_effective_permissions($1,$2))
  SELECT u.revision,t.revision,EXISTS(SELECT FROM permissions WHERE permission_name='dns.manage')
  FROM auth_sessions a JOIN users u ON u.id=a.user_id AND u.status='active'
  JOIN memberships m ON m.scope_id=a.scope_id AND m.user_id=u.id AND m.status='active'
  JOIN access_scopes scope ON scope.id=a.scope_id AND scope.kind='tenant'
  JOIN tenants t ON t.id=scope.tenant_id AND t.status='active'
  WHERE a.scope_id=$1 AND a.user_id=$2 AND a.id=$3 AND a.revoked_at IS NULL AND a.expires_at>statement_timestamp()
   AND (SELECT count(DISTINCT permission_name) FROM permissions WHERE permission_name IN ('sites.manage','certificates.manage'))=2
  FOR SHARE OF a`, actor.ScopeID, actor.UserID, actor.SessionID).Scan(&userRev, &tenantRev, &dns)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrPermissionDenied
	}
	return
}

// Keep the original serving set across retries. A domain removed in the
// meantime must never reappear in an edge snapshot, even after a failed order.
func queueSiteCertificate(ctx context.Context, tx pgx.Tx, actor Actor, item Site, before SiteFields) error {
	if actor.ScopeID != item.ScopeID {
		return ErrPermissionDenied
	}
	if !item.HTTPSEnabled || len(item.HTTPSPorts) == 0 || !item.Enabled {
		return fieldError("auto_certificate", "requires_https")
	}
	userRev, tenantRev, _, err := certificateGrants(ctx, tx, actor)
	if err != nil {
		return err
	}
	var binding, base int64
	var sans, previous []string
	var baseHTTPS bool
	var settled bool
	err = tx.QueryRow(ctx, `SELECT COALESCE(b.sequence,0),COALESCE(p.base_binding_revision,b.sequence,0),
   COALESCE(p.base_domains,$3::text[]),COALESCE(p.base_https,$4),v.sans,
   COALESCE((SELECT f.state='succeeded' FROM certificate_publication_intent_state_facts f WHERE f.tenant_scope_id=$1
     AND f.site_id=$2 AND f.binding_revision=b.sequence ORDER BY f.sequence DESC LIMIT 1),false)
  FROM (SELECT 1) seed LEFT JOIN site_pending_tls_719 p ON p.scope_id=$1 AND p.site_id=$2
  LEFT JOIN LATERAL (SELECT sequence,action,is_default,asset_id,version_id FROM certificate_site_binding_facts
    WHERE tenant_scope_id=$1 AND site_id=$2 ORDER BY sequence DESC LIMIT 1) b ON true
  LEFT JOIN certificate_assets a ON b.action='bind' AND b.is_default AND a.tenant_scope_id=$1 AND a.id=b.asset_id AND NOT a.disabled AND a.deleted_at IS NULL
  LEFT JOIN certificate_asset_versions v ON v.tenant_scope_id=$1 AND v.asset_id=a.id AND v.id=b.version_id
    AND v.not_before<=statement_timestamp() AND v.not_after>statement_timestamp()
    AND v.id=(SELECT version_id FROM certificate_asset_activation_facts WHERE tenant_scope_id=$1 AND asset_id=a.id ORDER BY sequence DESC LIMIT 1)
    AND NOT EXISTS(SELECT FROM certificate_asset_revocation_facts r WHERE r.tenant_scope_id=$1 AND r.asset_id=a.id AND r.version_id=v.id)`,
		item.ScopeID, item.ID, before.Domains, before.HTTPSEnabled).Scan(&binding, &base, &previous, &baseHTTPS, &sans, &settled)
	if err != nil {
		return err
	}
	kept := make([]string, 0, len(previous))
	for _, domain := range previous {
		if slices.Contains(item.Domains, domain) {
			kept = append(kept, domain)
		}
	}
	state := "queued"
	if settled && certificateasset.RequireCoverage(sans, item.Domains) == nil {
		state = "ready"
	}
	_, err = tx.Exec(ctx, `INSERT INTO site_auto_certificate_tasks AS prior
    (scope_id,site_id,generation,site_revision,actor_user_id,actor_session_id,actor_revision,tenant_revision,
     domains,base_domains,base_https,base_binding_revision,expected_binding_revision,state)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
    ON CONFLICT(scope_id,site_id) DO UPDATE SET generation=excluded.generation,site_revision=excluded.site_revision,
     actor_user_id=excluded.actor_user_id,actor_session_id=excluded.actor_session_id,actor_revision=excluded.actor_revision,
     tenant_revision=excluded.tenant_revision,domains=excluded.domains,base_domains=excluded.base_domains,
     base_https=excluded.base_https,base_binding_revision=excluded.base_binding_revision,expected_binding_revision=excluded.expected_binding_revision,
     order_id=NULL,state=excluded.state,failure_code=NULL,lease_id=NULL,next_check_at=excluded.next_check_at,deadline_at=excluded.deadline_at`,
		item.ScopeID, item.ID, uuid.New(), item.Revision, actor.UserID, actor.SessionID, userRev, tenantRev, item.Domains, kept, baseHTTPS, base, binding, state)
	return err
}
