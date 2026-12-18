package dnsacme

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var errCertificateZoneLookup = errors.New("certificate zone lookup required")

// Only the encrypted snapshot crosses the transaction boundary. The resolver
// does not hold a connection, the idempotency reservation or a provider lock.
type certificateZoneLookup struct {
	tenantID                             uuid.UUID
	providerType, keyID, uncovered, apex string
	ciphertext                           []byte
	revision, version                    int64
}

func (s *Store) bindCertificateZone(ctx context.Context, tx pgx.Tx, actor Actor, request CreateOrderRequest, lookup *certificateZoneLookup) error {
	if request.DNSProviderID == nil {
		return ErrInvalidInput
	}
	providerID := *request.DNSProviderID
	var tenantID uuid.UUID
	var providerType, keyID, status, managedBy string
	var ciphertext []byte
	var version, revision int64
	var revoked bool
	err := tx.QueryRow(ctx, `SELECT scope.tenant_id,provider.provider_type,provider.credential_key_id,
		provider.credential_ciphertext,provider.credential_version,provider.credential_revoked,provider.status,provider.managed_by,provider.revision
		FROM dns_providers provider
		JOIN access_scopes scope ON scope.id=provider.scope_id AND scope.kind='tenant'
		JOIN tenants tenant ON tenant.id=scope.tenant_id AND tenant.status='active'
		WHERE provider.scope_id=$1 AND provider.id=$2 FOR SHARE OF provider`,
		request.TargetScopeID, providerID).Scan(&tenantID, &providerType, &keyID, &ciphertext, &version, &revoked, &status, &managedBy, &revision)
	defer clear(ciphertext)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if IsPlatformManagedProvider(managedBy, request.TargetScopeID, providerID) {
		return ErrPlatformManagedProvider
	}
	if status != ProviderStatusVerified || revoked || version <= 0 {
		return ErrProviderDisabled
	}
	if lookup.apex != "" && (revision != lookup.revision || version != lookup.version || tenantID != lookup.tenantID || providerType != lookup.providerType || keyID != lookup.keyID) {
		return ErrRevisionConflict
	}
	_, uncovered, found, err := ManagedZoneFor(ctx, tx, request.TargetScopeID, providerID, request.Domains)
	if err != nil || found {
		return err
	}
	if lookup.apex == "" {
		if err := authorizeZoneDiscovery(ctx, tx, actor, request.CanManageDNS); err != nil {
			return err
		}
		*lookup = certificateZoneLookup{tenantID: tenantID, providerType: providerType, keyID: keyID,
			ciphertext: append([]byte(nil), ciphertext...), version: version, revision: revision, uncovered: uncovered}
		return errCertificateZoneLookup
	}
	apex := lookup.apex
	// Serialize same-scope bindings by apex. This avoids duplicate rows when
	// concurrent first requests discover the same account zone.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(
		'dns_zones.certificate:' || $1::text || ':' || $2,0))`, request.TargetScopeID, apex); err != nil {
		return err
	}
	existing := func() (bool, error) {
		var status string
		err := tx.QueryRow(ctx, `SELECT status FROM dns_zones
			WHERE scope_id=$1 AND provider_id=$2 AND name=$3
			ORDER BY allocation_disabled DESC,created_at DESC,id DESC LIMIT 1 FOR SHARE`,
			request.TargetScopeID, providerID, apex).Scan(&status)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		if err == nil && status == ResourceStatusFailed {
			return false, &OrderDomainError{Err: ErrDNSZoneUnavailable, Domain: uncovered}
		}
		return true, err
	}
	if found, err := existing(); err != nil || found {
		return err
	}
	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	var activeNameExists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM dns_zones
		WHERE scope_id=$1 AND name=$2 AND NOT allocation_disabled)`,
		request.TargetScopeID, apex).Scan(&activeNameExists); err != nil {
		return err
	}
	allocationDisabled := activeNameExists
	insert := func(allocationDisabled bool) (int64, error) {
		result, err := tx.Exec(ctx, `INSERT INTO dns_zones(id,scope_id,provider_id,name,provider_zone_apex,
			created_by_user_id,updated_by_user_id,is_default,random_allocation,allocation_disabled)
			VALUES($1,$2,$3,$4,$4,$5,$5,false,false,$6)
			ON CONFLICT (scope_id,name) WHERE NOT allocation_disabled DO NOTHING`,
			id, request.TargetScopeID, providerID, apex, actor.UserID, allocationDisabled)
		if err != nil {
			return 0, err
		}
		return result.RowsAffected(), nil
	}
	created, err := insert(activeNameExists)
	if err != nil {
		return err
	}
	if created == 0 && !activeNameExists {
		// A manual zone may have won the active-name race after our check.
		if found, err := existing(); err != nil || found {
			return err
		}
		allocationDisabled = true
		created, err = insert(true)
		if err != nil {
			return err
		}
	}
	if created == 0 {
		return ErrConflict
	}
	if err := s.appendAudit(ctx, tx, actor, request.TargetScopeID, request.RequestID,
		"dns.zone.create", "dns_zone", id,
		map[string]any{"name": apex, "provider_id": providerID, "source": "certificate.order.create",
			"allocation_disabled": allocationDisabled}); err != nil {
		return err
	}
	return nil
}

func authorizeZoneDiscovery(ctx context.Context, tx pgx.Tx, actor Actor, canManageDNS bool) error {
	if !canManageDNS {
		return ErrPermissionDenied
	}
	var allowed bool
	if err := tx.QueryRow(ctx, `WITH granted AS (
		SELECT permission_name FROM custom_rbac_effective_permissions($1,$2)
		UNION SELECT p.permission_name FROM memberships m
		JOIN users u ON u.id=m.user_id AND u.status='active'
		JOIN role_assignments a ON a.scope_id=m.scope_id AND a.user_id=m.user_id
		JOIN role_permissions p ON p.role_id=a.role_id
		WHERE m.scope_id=$1 AND m.user_id=$2 AND m.status='active' AND $3='platform'
	) SELECT EXISTS (SELECT FROM granted WHERE permission_name='platform.admin') OR
		(SELECT count(*) FROM granted WHERE permission_name IN ('dns.manage','certificates.manage'))=2`,
		actor.ScopeID, actor.UserID, actor.ScopeKind).Scan(&allowed); err != nil {
		return err
	}
	if !allowed {
		return ErrPermissionDenied
	}
	return nil
}

func (s *Service) ensureCertificateProviderZone(ctx context.Context, request CreateOrderRequest, lookup *certificateZoneLookup) error {
	bound, ok := s.cipher.(BoundCredentialCipher)
	if !ok {
		return ErrCredentialUnavailable
	}
	plaintext, err := bound.DecryptCredential(CredentialBinding{
		TenantID: lookup.tenantID, ScopeID: request.TargetScopeID, ProviderID: *request.DNSProviderID,
	}, lookup.keyID, lookup.ciphertext)
	defer clear(plaintext)
	if err != nil {
		return ErrCredentialUnavailable
	}
	credentials, err := parseProviderCredentials(plaintext)
	if err != nil {
		return ErrProviderCredentialsInvalid
	}
	defer clear(credentials)
	zone := certificateDomainsCommonZone(request.Domains)
	if zone == "" {
		return &OrderDomainError{Err: ErrDNSZoneUnavailable, Domain: lookup.uncovered}
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	apex, err := s.zoneApex(lookupCtx, lookup.providerType, credentials, zone)
	if errors.Is(err, ErrZoneNotHosted) || err == nil && apex == "" {
		return &OrderDomainError{Err: ErrDNSZoneUnavailable, Domain: lookup.uncovered}
	}
	if err != nil {
		return err
	}
	for _, domain := range request.Domains {
		base := strings.TrimPrefix(domain, "*.")
		if base != apex && !strings.HasSuffix(base, "."+apex) {
			return &OrderDomainError{Err: ErrDNSZoneUnavailable, Domain: base}
		}
	}
	lookup.apex = apex
	return nil
}

// Resolve the common name so a delegated subzone of one domain cannot hide a
// parent zone that covers the entire certificate.
func certificateDomainsCommonZone(domains []string) string {
	if len(domains) == 0 {
		return ""
	}
	zone := strings.TrimPrefix(domains[0], "*.")
	for _, domain := range domains[1:] {
		base := strings.TrimPrefix(domain, "*.")
		for base != zone && !strings.HasSuffix(base, "."+zone) {
			_, remainder, ok := strings.Cut(zone, ".")
			if !ok {
				return ""
			}
			zone = remainder
		}
	}
	if !strings.Contains(zone, ".") {
		return ""
	}
	return zone
}
