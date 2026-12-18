package dnsacme

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Bind a normal certificate request to the tenant account's actual hosted
// zone only when the tenant has not saved that zone locally. The row is not a
// CNAME allocation default; a same-name active platform zone remains intact.
func (s *Service) ensureCertificateProviderZone(ctx context.Context, tx pgx.Tx, actor Actor, request CreateOrderRequest) error {
	if request.DNSProviderID == nil {
		return ErrInvalidInput
	}
	providerID := *request.DNSProviderID
	var tenantID uuid.UUID
	var providerType, keyID, status, managedBy string
	var ciphertext []byte
	var version int64
	var revoked bool
	err := tx.QueryRow(ctx, `SELECT scope.tenant_id,provider.provider_type,provider.credential_key_id,
		provider.credential_ciphertext,provider.credential_version,provider.credential_revoked,provider.status,provider.managed_by
		FROM dns_providers provider
		JOIN access_scopes scope ON scope.id=provider.scope_id AND scope.kind='tenant'
		JOIN tenants tenant ON tenant.id=scope.tenant_id AND tenant.status='active'
		WHERE provider.scope_id=$1 AND provider.id=$2 FOR SHARE OF provider`,
		request.TargetScopeID, providerID).Scan(&tenantID, &providerType, &keyID, &ciphertext, &version, &revoked, &status, &managedBy)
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
	_, uncovered, found, err := ManagedZoneFor(ctx, tx, request.TargetScopeID, providerID, request.Domains)
	if err != nil || found {
		return err
	}
	bound, ok := s.cipher.(BoundCredentialCipher)
	if !ok {
		return ErrCredentialUnavailable
	}
	plaintext, err := bound.DecryptCredential(CredentialBinding{
		TenantID: tenantID, ScopeID: request.TargetScopeID, ProviderID: providerID,
	}, keyID, ciphertext)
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
		return &OrderDomainError{Err: ErrDNSZoneUnavailable, Domain: uncovered}
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	apex, err := s.zoneApex(lookupCtx, providerType, credentials, zone)
	if errors.Is(err, ErrZoneNotHosted) || err == nil && apex == "" {
		return &OrderDomainError{Err: ErrDNSZoneUnavailable, Domain: uncovered}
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

	// Serialize same-scope bindings by apex. This avoids duplicate rows when
	// concurrent first requests discover the same account zone.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(
		'dns_zones.certificate:' || $1::text || ':' || $2,0))`, request.TargetScopeID, apex); err != nil {
		return err
	}
	var existingID uuid.UUID
	var existingStatus string
	err = tx.QueryRow(ctx, `SELECT id,status FROM dns_zones
		WHERE scope_id=$1 AND provider_id=$2 AND name=$3
		ORDER BY allocation_disabled DESC,created_at DESC,id DESC LIMIT 1 FOR SHARE`,
		request.TargetScopeID, providerID, apex).Scan(&existingID, &existingStatus)
	if err == nil {
		if existingStatus == ResourceStatusFailed {
			return &OrderDomainError{Err: ErrDNSZoneUnavailable, Domain: uncovered}
		}
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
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
		err = tx.QueryRow(ctx, `SELECT id,status FROM dns_zones
			WHERE scope_id=$1 AND provider_id=$2 AND name=$3
			ORDER BY allocation_disabled DESC,created_at DESC,id DESC LIMIT 1 FOR SHARE`,
			request.TargetScopeID, providerID, apex).Scan(&existingID, &existingStatus)
		if err == nil {
			if existingStatus == ResourceStatusFailed {
				return &OrderDomainError{Err: ErrDNSZoneUnavailable, Domain: uncovered}
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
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
	if err := s.store.appendAudit(ctx, tx, actor, request.TargetScopeID, request.RequestID,
		"dns.zone.create", "dns_zone", id,
		map[string]any{"name": apex, "provider_id": providerID, "source": "certificate.order.create",
			"allocation_disabled": allocationDisabled}); err != nil {
		return err
	}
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
