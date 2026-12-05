package dnsacme

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/tenantaccess"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Tenant copies of the platform configuration have deterministic identifiers,
// so no mapping table is needed: the provider copy of a tenant scope and the
// zone copy of a platform CNAME domain are UUIDv5 values of their sources.
var platformCopyNamespace = uuid.MustParse("6f9b1f5e-5a43-4a8e-9a0c-1c3d5e7f9b21")

func PlatformProviderCopyID(scopeID uuid.UUID) uuid.UUID {
	return uuid.NewSHA1(platformCopyNamespace, []byte("provider/"+scopeID.String()))
}

func PlatformZoneCopyID(scopeID, platformZoneID uuid.UUID) uuid.UUID {
	return uuid.NewSHA1(platformCopyNamespace, []byte("zone/"+scopeID.String()+"/"+platformZoneID.String()))
}

// The account is part of a domain's write authority. Keep the previous copy
// immutable when a domain moves, including its pending provider receipts.
func platformZoneIdentity(zone platformZoneV) uuid.UUID {
	if zone.AccountID == uuid.Nil {
		return zone.ID
	}
	return uuid.NewSHA1(zone.ID, []byte("dns-account/"+zone.AccountID.String()))
}

// IsPlatformManagedProvider: the row is the platform DNS copy of its tenant
// scope (DNS-SEC-20261027-01). managed_by is the durable mark (migration
// 569); the deterministic copy id also counts, so a copy synced before 569
// is refused before the next platform sync re-marks it.
func IsPlatformManagedProvider(managedBy string, scopeID, providerID uuid.UUID) bool {
	return managedBy == ProviderManagedByPlatform || providerID == PlatformProviderCopyID(scopeID)
}

// platformManagedRefusal is the error for editing, deleting or verifying the
// platform DNS copy: a tenant does not see the copy, so for it the copy does not exist (ErrNotFound, nothing disclosed);
// the platform side gets ErrPlatformManagedProvider.
func platformManagedRefusal(actor Actor) error {
	if actor.ScopeKind == "tenant" {
		return ErrNotFound
	}
	return ErrPlatformManagedProvider
}

// refusePlatformManagedUse: ErrPlatformManagedProvider when providerID is
// the platform DNS copy of scopeID and the actor is not a platform
// administrator. Only the platform side may use the platform credentials
// beyond the CNAME records it allocated (a zone or a DNS-01 order it places
// on a tenant's behalf); a tenant cannot widen the delegation. An unknown
// provider is left to the caller.
func refusePlatformManagedUse(ctx context.Context, q tenantaccess.Querier, actor Actor, scopeID, providerID uuid.UUID) error {
	var managedBy string
	err := q.QueryRow(ctx, `SELECT managed_by FROM dns_providers WHERE scope_id=$1 AND id=$2`, scopeID, providerID).
		Scan(&managedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if !IsPlatformManagedProvider(managedBy, scopeID, providerID) {
		return nil
	}
	if actor.ScopeKind == "platform" {
		admin, err := tenantaccess.IsPlatformAdmin(ctx, q, actor.UserID, actor.ScopeID)
		if err != nil || admin {
			return err
		}
	}
	return ErrPlatformManagedProvider
}

// platformProviderName is the tenant provider copy's name (unique per scope).
const platformProviderName = "平台DNS配置"

// platformBinding binds the platform credential ciphertext to the document's
// binding identifier (the platform scope has no tenant).
func platformBinding(id uuid.UUID) CredentialBinding {
	return CredentialBinding{TenantID: id, ScopeID: id, ProviderID: id}
}

// platformSyncTenant is an active tenant scope and the member the copied
// provider/zone rows are attributed to (the write runtime requires the
// provider creator to be an active member of the scope).
type platformSyncTenant struct {
	tenantID, scopeID, userID uuid.UUID
}

// platformSyncTenants lists the active tenant scopes to sync; a non-nil
// scopeID restricts the list to that scope.
func (s *Store) platformSyncTenants(ctx context.Context, scopeID *uuid.UUID) ([]platformSyncTenant, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT scope.tenant_id, scope.id, member.user_id
		FROM access_scopes scope
		JOIN tenants tenant ON tenant.id=scope.tenant_id AND tenant.status='active'
		JOIN LATERAL (
			SELECT membership.user_id FROM memberships membership
			JOIN users member_user ON member_user.id=membership.user_id AND member_user.status='active'
			WHERE membership.scope_id=scope.id AND membership.status='active'
			ORDER BY membership.created_at, membership.user_id LIMIT 1
		) member ON true
		WHERE scope.kind='tenant' AND ($1::uuid IS NULL OR scope.id=$1)
		ORDER BY scope.id`, scopeID)
	if err != nil {
		return nil, fmt.Errorf("list platform DNS tenants: %w", err)
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (platformSyncTenant, error) {
		var value platformSyncTenant
		return value, row.Scan(&value.tenantID, &value.scopeID, &value.userID)
	})
}

// PlatformTenants returns the tenant scopes holding a provider copy.
func (s *Store) PlatformTenants(ctx context.Context) ([]PlatformTenant, error) {
	rows, err := s.pool.Query(ctx, `SELECT scope.tenant_id, scope.id FROM access_scopes scope WHERE scope.kind='tenant'`)
	if err != nil {
		return nil, fmt.Errorf("list tenant scopes: %w", err)
	}
	scopes, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (PlatformTenant, error) {
		var value PlatformTenant
		return value, row.Scan(&value.TenantID, &value.ScopeID)
	})
	if err != nil {
		return nil, err
	}
	copies := make([]uuid.UUID, len(scopes))
	byScope := make(map[uuid.UUID]PlatformTenant, len(scopes))
	for index, scope := range scopes {
		copies[index] = PlatformProviderCopyID(scope.ScopeID)
		byScope[scope.ScopeID] = scope
	}
	// Any DNS account's copy counts (the default one may be disconnected).
	rows, err = s.pool.Query(ctx, `SELECT DISTINCT scope_id FROM dns_providers
		WHERE managed_by='platform' OR id = ANY($1) ORDER BY scope_id`, copies)
	if err != nil {
		return nil, fmt.Errorf("list platform DNS provider copies: %w", err)
	}
	present, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, err
	}
	result := make([]PlatformTenant, 0, len(present))
	for _, id := range present {
		if tenant, ok := byScope[id]; ok {
			result = append(result, tenant)
		}
	}
	return result, nil
}

func tenantScopes(ctx context.Context, database rowsQuerier) ([]uuid.UUID, error) {
	rows, err := database.Query(ctx, `SELECT id FROM access_scopes WHERE kind='tenant' ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list tenant scopes: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

// platformCopyIDs returns the derived provider copy ids of every tenant scope
// for every DNS account and, per platform CNAME domain, the derived ids of
// its zone copies.
func platformCopyIDs(ctx context.Context, database rowsQuerier, accounts []uuid.UUID,
	zones []platformZoneV) ([]uuid.UUID, map[uuid.UUID][]uuid.UUID, error) {
	scopes, err := tenantScopes(ctx, database)
	if err != nil {
		return nil, nil, err
	}
	providers := make([]uuid.UUID, 0, len(scopes)*len(accounts))
	for _, scope := range scopes {
		for _, account := range accounts {
			providers = append(providers, PlatformAccountCopyID(scope, account))
		}
	}
	byZone := make(map[uuid.UUID][]uuid.UUID, len(zones))
	for _, zone := range zones {
		ids := make([]uuid.UUID, 0, len(scopes)*2)
		for _, scope := range scopes {
			ids = append(ids, PlatformZoneCopyID(scope, platformZoneIdentity(zone)))
			if zone.AccountID != uuid.Nil {
				ids = append(ids, PlatformZoneCopyID(scope, zone.ID))
			}
		}
		byZone[zone.ID] = ids
	}
	return providers, byZone, nil
}

// platformZonesInUse reports the platform CNAME domains whose tenant copies
// still hold CNAME hostname claims (allocated site/package CNAMEs).
func platformZonesInUse(ctx context.Context, database rowsQuerier, copies map[uuid.UUID][]uuid.UUID) (map[uuid.UUID]bool, error) {
	owner := map[uuid.UUID]uuid.UUID{}
	all := make([]uuid.UUID, 0)
	for platformID, ids := range copies {
		for _, id := range ids {
			owner[id] = platformID
			all = append(all, id)
		}
	}
	result := map[uuid.UUID]bool{}
	if len(all) == 0 {
		return result, nil
	}
	rows, err := database.Query(ctx, `SELECT DISTINCT claim.zone_id FROM cname_hostname_claims claim
		JOIN cname_allocations allocation ON allocation.tenant_scope_id=claim.tenant_scope_id AND allocation.id=claim.allocation_id
		WHERE claim.zone_id = ANY($1) AND claim.id IN (allocation.current_claim_id,allocation.lkg_claim_id) AND (
		 EXISTS(SELECT 1 FROM cname_site_bindings binding JOIN sites site ON site.scope_id=binding.tenant_scope_id AND site.id=binding.site_id
		   WHERE binding.tenant_scope_id=claim.tenant_scope_id AND site.deleted_at IS NULL
		     AND allocation.id IN (binding.current_allocation_id,binding.lkg_allocation_id))
		 OR EXISTS(SELECT 1 FROM cname_stream_bindings binding JOIN l4_forwards stream ON stream.scope_id=binding.tenant_scope_id AND stream.id=binding.stream_id
		   WHERE binding.tenant_scope_id=claim.tenant_scope_id AND stream.deleted_at IS NULL AND binding.allocation_id=allocation.id))`, all)
	if err != nil {
		return nil, fmt.Errorf("load platform CNAME domain usage: %w", err)
	}
	used, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, err
	}
	for _, id := range used {
		result[owner[id]] = true
	}
	return result, nil
}

// SyncPlatformTenants copies the platform DNS configuration into every active
// tenant scope: one verified dns_providers row (credentials re-encrypted for
// the tenant binding), one dns_zones row per CNAME domain and the TTL in
// dns_legacy_settings. It returns the number of tenant scopes in sync; a
// per-tenant failure is recorded as the platform sync error and the remaining
// tenants still sync.
func (s *Service) SyncPlatformTenants(ctx context.Context) (int, error) {
	if s == nil || s.store == nil || s.store.pool == nil || ctx == nil {
		return 0, ErrInvalidInput
	}
	_, doc, err := loadPlatformDocument(ctx, s.store.pool, false)
	if err != nil {
		return 0, err
	}
	sources := doc.sources()
	// Copies of a disconnected default account or a removed account are disabled.
	firstFailure, err := s.store.disablePlatformCopies(ctx, sources)
	if err != nil {
		return 0, err
	}
	if len(sources) == 0 {
		return 0, s.store.recordPlatformSync(ctx, firstFailure)
	}
	boundCipher, ok := s.cipher.(BoundCredentialCipher)
	if !ok {
		return 0, s.store.recordPlatformSync(ctx, "credential_encryption_unavailable")
	}
	plaintexts, err := decryptPlatformSources(boundCipher, sources)
	if err != nil {
		return 0, s.store.recordPlatformSync(ctx, "credential_encryption_unavailable")
	}
	defer clearPlaintexts(plaintexts)
	tenants, err := s.store.platformSyncTenants(ctx, nil)
	if err != nil {
		return 0, err
	}
	synced := 0
	for _, tenant := range tenants {
		if ctx.Err() != nil {
			return synced, ctx.Err()
		}
		code := s.syncPlatformTenant(ctx, boundCipher, doc, sources, plaintexts, tenant)
		if code == "" {
			synced++
		} else if firstFailure == "" {
			firstFailure = code
		}
	}
	return synced, s.store.recordPlatformSync(ctx, firstFailure)
}

func decryptPlatformSources(cipher BoundCredentialCipher, sources []platformSource) (map[uuid.UUID][]byte, error) {
	plaintexts := make(map[uuid.UUID][]byte, len(sources))
	for _, source := range sources {
		plaintext, err := cipher.DecryptCredential(platformBinding(source.BindingID), source.KeyID, source.Ciphertext)
		if err != nil {
			clearPlaintexts(plaintexts)
			return nil, err
		}
		plaintexts[source.ID] = plaintext
	}
	return plaintexts, nil
}

func clearPlaintexts(plaintexts map[uuid.UUID][]byte) {
	for _, plaintext := range plaintexts {
		clear(plaintext)
	}
}

// disablePlatformCopies disables the enabled tenant provider copies of DNS
// accounts that are not configured (断开 DNS 服务商, a removed account): the
// copy's credential is revoked (migration 106) and allocation, 记录修复 and
// DNS-01 see no usable provider; its zones and the records written stay. A
// copy held by an in-flight DNS mutation claim (migration 089) is left for
// the next synchronisation and reported as platform_sync_retry.
func (s *Store) disablePlatformCopies(ctx context.Context, sources []platformSource) (string, error) {
	scopes, err := tenantScopes(ctx, s.pool)
	if err != nil {
		return "", err
	}
	copies := make([]uuid.UUID, len(scopes))
	active := make([]uuid.UUID, 0, len(scopes)*len(sources))
	for index, scope := range scopes {
		copies[index] = PlatformProviderCopyID(scope)
		for _, source := range sources {
			active = append(active, PlatformAccountCopyID(scope, source.ID))
		}
	}
	rows, err := s.pool.Query(ctx, `SELECT scope_id, id FROM dns_providers
		WHERE (managed_by='platform' OR id = ANY($1)) AND status<>'disabled' AND id <> ALL($2)
		ORDER BY scope_id`, copies, active)
	if err != nil {
		return "", fmt.Errorf("list platform DNS provider copies: %w", err)
	}
	type copyRow struct{ scopeID, id uuid.UUID }
	enabled, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (copyRow, error) {
		var value copyRow
		return value, row.Scan(&value.scopeID, &value.id)
	})
	if err != nil || len(enabled) == 0 {
		return "", err
	}
	failure := ""
	for _, item := range enabled {
		if _, err := s.pool.Exec(ctx, `UPDATE dns_providers SET status='disabled', revision=revision+1, updated_at=now()
			WHERE scope_id=$1 AND id=$2 AND status<>'disabled'`, item.scopeID, item.id); err != nil && failure == "" {
			failure = "platform_sync_retry"
		}
	}
	return failure, nil
}

var (
	// ErrPlatformTenantSyncRetry: the tenant copy could not be written now
	// (an in-flight DNS mutation claim, a serialization failure); retry later.
	ErrPlatformTenantSyncRetry = errors.New("platform DNS tenant copy: retry later")
	// ErrPlatformTenantSyncFailed: the platform DNS configuration exists but
	// cannot be copied into the tenant (credentials unavailable, no active
	// member, a provider of the same name) until the platform or tenant changes.
	ErrPlatformTenantSyncFailed = errors.New("platform DNS tenant copy failed")
)

// EnsurePlatformTenantCopy copies the platform DNS configuration into one
// tenant scope that has no provider copy yet (a tenant created after the
// platform configuration was saved). It reports whether it wrote the copy; a
// scope that already holds one, or a platform without DNS configuration, is
// left untouched. The platform document's sync status is not changed.
func (s *Service) EnsurePlatformTenantCopy(ctx context.Context, scopeID uuid.UUID) (bool, error) {
	if s == nil || s.store == nil || s.store.pool == nil || ctx == nil || scopeID == uuid.Nil {
		return false, ErrInvalidInput
	}
	_, doc, err := loadPlatformDocument(ctx, s.store.pool, false)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	sources := doc.sources()
	if len(sources) == 0 {
		return false, nil
	}
	wanted := make([]uuid.UUID, len(sources))
	for index, source := range sources {
		wanted[index] = PlatformAccountCopyID(scopeID, source.ID)
	}
	var present int
	if err := s.store.pool.QueryRow(ctx, `SELECT count(*) FROM dns_providers WHERE scope_id=$1 AND id = ANY($2)`,
		scopeID, wanted).Scan(&present); err != nil {
		return false, err
	}
	if present == len(wanted) {
		return false, nil
	}
	boundCipher, ok := s.cipher.(BoundCredentialCipher)
	if !ok {
		return false, fmt.Errorf("%w: credential_encryption_unavailable", ErrPlatformTenantSyncFailed)
	}
	plaintexts, err := decryptPlatformSources(boundCipher, sources)
	if err != nil {
		return false, fmt.Errorf("%w: credential_encryption_unavailable", ErrPlatformTenantSyncFailed)
	}
	defer clearPlaintexts(plaintexts)
	tenants, err := s.store.platformSyncTenants(ctx, &scopeID)
	if err != nil {
		return false, err
	}
	if len(tenants) == 0 {
		return false, fmt.Errorf("%w: no active tenant member", ErrPlatformTenantSyncFailed)
	}
	// A zone conflict still commits the provider copy and the other zones;
	// the caller's zone resolution reports what is missing.
	switch code := s.syncPlatformTenant(ctx, boundCipher, doc, sources, plaintexts, tenants[0]); code {
	case "", "platform_zone_conflict":
		return true, nil
	case "platform_sync_retry":
		return false, ErrPlatformTenantSyncRetry
	default:
		return false, fmt.Errorf("%w: %s", ErrPlatformTenantSyncFailed, code)
	}
}

func (s *Store) recordPlatformSync(ctx context.Context, failure string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		scopeID, doc, err := loadPlatformDocument(ctx, tx, true)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		doc.SyncError, doc.SyncedAt = failure, &now
		return savePlatformDocument(ctx, tx, scopeID, doc)
	})
}

var errPlatformZoneConflict = errors.New("tenant zone of the same name belongs to another provider")

// syncPlatformTenant returns "" on success or a stable failure code.
func (s *Service) syncPlatformTenant(ctx context.Context, cipher BoundCredentialCipher, doc platformDocument,
	sources []platformSource, plaintexts map[uuid.UUID][]byte, tenant platformSyncTenant) string {
	conflict := false
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		_, current, err := loadPlatformDocument(ctx, tx, true)
		if err != nil {
			return err
		}
		if current.Revision != doc.Revision || !reflect.DeepEqual(current.Zones, doc.Zones) {
			return ErrRevisionConflict
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('dns_zones.default:' || $1::text, 0))`,
			tenant.scopeID); err != nil {
			return err
		}
		providers := make(map[uuid.UUID]uuid.UUID, len(sources))
		for _, source := range sources {
			providerID, err := syncPlatformProvider(ctx, tx, cipher, source, plaintexts[source.ID], tenant)
			if err != nil {
				return err
			}
			providers[source.ID] = providerID
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO dns_legacy_settings(scope_id, tenant_id, ttl, revision, updated_by_user_id, updated_at)
			VALUES($1,$2,$3,1,$4,now())
			ON CONFLICT(scope_id) DO UPDATE SET ttl=EXCLUDED.ttl, revision=dns_legacy_settings.revision+1,
				updated_by_user_id=EXCLUDED.updated_by_user_id, updated_at=now()
			WHERE dns_legacy_settings.ttl<>EXCLUDED.ttl`,
			tenant.scopeID, tenant.tenantID, doc.TTL, tenant.userID); err != nil {
			return err
		}
		conflict, err = syncPlatformZones(ctx, tx, providers, doc.accountIDs(), doc.Zones, tenant)
		if err != nil {
			return err
		}
		// Sites created before the DNS configuration existed get their CNAME.
		_, err = RequeueCNAMEConfigFailures(ctx, tx, tenant.scopeID, "platform_dns_sync", time.Now().UTC())
		return err
	})
	switch {
	case err == nil && conflict:
		return "platform_zone_conflict"
	case err == nil:
		return ""
	case errors.Is(err, ErrCredentialUnavailable):
		return "credential_encryption_unavailable"
	case isUniqueViolation(err):
		return "platform_provider_name_conflict"
	default:
		// A provider or zone with an in-flight DNS mutation claim refuses
		// updates (migration 089); the next synchronisation retries.
		return "platform_sync_retry"
	}
}

// syncPlatformProvider creates or refreshes the tenant's provider copy. The
// row keeps its id across provider type and credential changes (zones and
// CNAME claims reference it); an unchanged copy is left untouched so its
// credential version does not move.
func syncPlatformProvider(ctx context.Context, tx pgx.Tx, cipher BoundCredentialCipher, source platformSource,
	plaintext []byte, tenant platformSyncTenant) (uuid.UUID, error) {
	providerID := PlatformAccountCopyID(tenant.scopeID, source.ID)
	binding := CredentialBinding{TenantID: tenant.tenantID, ScopeID: tenant.scopeID, ProviderID: providerID}
	var providerType, status, keyID, managedBy string
	var ciphertext []byte
	err := tx.QueryRow(ctx, `SELECT provider_type, status, credential_key_id, credential_ciphertext, managed_by
		FROM dns_providers WHERE scope_id=$1 AND id=$2 FOR UPDATE`, tenant.scopeID, providerID).
		Scan(&providerType, &status, &keyID, &ciphertext, &managedBy)
	exists := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, err
	}
	if exists && managedBy != ProviderManagedByPlatform {
		// A copy written before migration 569 (managed_by is not one of the
		// columns the provider claim guard of 089 protects).
		if _, err := tx.Exec(ctx, `UPDATE dns_providers SET managed_by='platform' WHERE scope_id=$1 AND id=$2`,
			tenant.scopeID, providerID); err != nil {
			return uuid.Nil, err
		}
	}
	if exists && providerType == source.ProviderType && status == "verified" {
		current, decryptErr := cipher.DecryptCredential(binding, keyID, ciphertext)
		same := decryptErr == nil && bytes.Equal(current, plaintext)
		clear(current)
		if same {
			return providerID, nil
		}
	}
	newKeyID, newCiphertext, err := cipher.EncryptCredential(binding, plaintext)
	if err != nil {
		return uuid.Nil, ErrCredentialUnavailable
	}
	defer clear(newCiphertext)
	if !exists {
		_, err = tx.Exec(ctx, `INSERT INTO dns_providers(id, scope_id, name, provider_type, credential_key_id,
				credential_ciphertext, status, created_by_user_id, updated_by_user_id, managed_by)
			VALUES($1,$2,$3,$4,$5,$6,'verified',$7,$7,'platform')`, providerID, tenant.scopeID,
			platformAccountProviderName(source.DisplayID), source.ProviderType,
			newKeyID, newCiphertext, tenant.userID)
		return providerID, err
	}
	_, err = tx.Exec(ctx, `UPDATE dns_providers SET provider_type=$3, credential_key_id=$4, credential_ciphertext=$5,
			status='verified', revision=revision+1, updated_by_user_id=$6, updated_at=now()
		WHERE scope_id=$1 AND id=$2`, tenant.scopeID, providerID, source.ProviderType, newKeyID, newCiphertext, tenant.userID)
	return providerID, err
}

// syncPlatformZones gives the tenant one dns_zones row per platform CNAME
// domain, on the provider copy of the domain's DNS account; the first one
// becomes the tenant's default CNAME allocation zone when the tenant has
// none. A tenant zone of the same name on another provider is reported
// (conflict), never taken over. A domain whose account is not configured
// keeps the copy it has. Copies of removed platform domains leave allocation and keep their history.
func syncPlatformZones(ctx context.Context, tx pgx.Tx, providers map[uuid.UUID]uuid.UUID, accounts []uuid.UUID,
	zones []platformZoneV, tenant platformSyncTenant) (bool, error) {
	conflict := false
	keep := make([]uuid.UUID, 0, len(zones))
	ordered := append([]platformZoneV(nil), zones...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].DisplayID < ordered[j].DisplayID })
	for _, zone := range ordered {
		copyID := PlatformZoneCopyID(tenant.scopeID, platformZoneIdentity(zone))
		keep = append(keep, copyID)
		providerID, configured := providers[zone.AccountID]
		rows, err := tx.Query(ctx, `SELECT zone.id, zone.name, COALESCE(zone.provider_zone_apex,''), zone.random_allocation, zone.provider_id,
			zone.allocation_disabled, provider.managed_by FROM dns_zones zone
			JOIN dns_providers provider ON provider.scope_id=zone.scope_id AND provider.id=zone.provider_id
			WHERE zone.scope_id=$1 AND (zone.id=$2 OR zone.name=$3)`, tenant.scopeID, copyID, zone.Name)
		if err != nil {
			return false, err
		}
		type existing struct {
			id, providerID uuid.UUID
			name, apex     string
			random         bool
			disabled       bool
			managedBy      string
		}
		found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (existing, error) {
			var value existing
			return value, row.Scan(&value.id, &value.name, &value.apex, &value.random, &value.providerID, &value.disabled, &value.managedBy)
		})
		if err != nil {
			return false, err
		}
		var copyRow *existing
		taken := false
		for index := range found {
			if found[index].id == copyID {
				copyRow = &found[index]
			} else if !found[index].disabled {
				if IsPlatformManagedProvider(found[index].managedBy, tenant.scopeID, found[index].providerID) {
					if _, err := tx.Exec(ctx, `UPDATE dns_zones SET allocation_disabled=true,is_default=false,random_allocation=false WHERE scope_id=$1 AND id=$2`, tenant.scopeID, found[index].id); err != nil {
						return false, err
					}
				} else {
					taken = true
				}
			}
		}
		if copyRow != nil && copyRow.disabled {
			if _, err := tx.Exec(ctx, `UPDATE dns_zones SET allocation_disabled=false WHERE scope_id=$1 AND id=$2`, tenant.scopeID, copyID); err != nil {
				return false, err
			}
		}
		switch {
		case taken:
			conflict = true
		case copyRow == nil && !configured:
			continue // created once its DNS account is configured
		case copyRow != nil && configured && copyRow.providerID != providerID:
			// The domain moved to another DNS account (only without
			// allocated CNAMEs): the copy follows it.
			if _, err := tx.Exec(ctx, `UPDATE dns_zones SET provider_id=$3, name=$4, provider_zone_apex=NULLIF($5,''),
				revision=revision+1, updated_by_user_id=$6, updated_at=now()
				WHERE scope_id=$1 AND id=$2`, tenant.scopeID, copyID, providerID, zone.Name, zone.ProviderZoneApex,
				tenant.userID); err != nil {
				return false, err
			}
		case copyRow != nil && copyRow.name != zone.Name:
			if _, err := tx.Exec(ctx, `UPDATE dns_zones SET name=$3, provider_zone_apex=NULLIF($5,''), revision=revision+1,
				updated_by_user_id=$4, updated_at=now()
				WHERE scope_id=$1 AND id=$2`, tenant.scopeID, copyID, zone.Name, tenant.userID, zone.ProviderZoneApex); err != nil {
				return false, err
			}
		case copyRow != nil && zone.ProviderZoneApex != "" && copyRow.apex != zone.ProviderZoneApex:
			// The apex is not zone authority (089 digests): no revision bump.
			if _, err := tx.Exec(ctx, `UPDATE dns_zones SET provider_zone_apex=$3 WHERE scope_id=$1 AND id=$2`,
				tenant.scopeID, copyID, zone.ProviderZoneApex); err != nil {
				return false, err
			}
		case copyRow == nil:
			if _, err := tx.Exec(ctx, `INSERT INTO dns_zones(id, scope_id, provider_id, name, created_by_user_id,
					updated_by_user_id, is_default, provider_zone_apex, random_allocation)
				VALUES($1,$2,$3,$4,$5,$5,NOT EXISTS (SELECT 1 FROM dns_zones WHERE scope_id=$2 AND is_default),NULLIF($6,''),$7)`,
				copyID, tenant.scopeID, providerID, zone.Name, tenant.userID, zone.ProviderZoneApex, zone.RandomAllocation); err != nil {
				return false, err
			}
		}
		// fix-cnamerand (549): the random-allocation mark follows the platform
		// domain. It is not zone authority (089 digests): no revision bump, so
		// an in-flight DNS mutation claim does not block it.
		if copyRow != nil && copyRow.random != zone.RandomAllocation {
			if _, err := tx.Exec(ctx, `UPDATE dns_zones SET random_allocation=$3 WHERE scope_id=$1 AND id=$2`,
				tenant.scopeID, copyID, zone.RandomAllocation); err != nil {
				return false, err
			}
		}
	}
	copies := make([]uuid.UUID, len(accounts))
	for index, account := range accounts {
		copies[index] = PlatformAccountCopyID(tenant.scopeID, account)
	}
	_, err := tx.Exec(ctx, `UPDATE dns_zones zone SET allocation_disabled=true,is_default=false,random_allocation=false
		WHERE zone.scope_id=$1 AND zone.provider_id = ANY($2) AND zone.id <> ALL($3) AND NOT zone.allocation_disabled`,
		tenant.scopeID, copies, keep)
	if err == nil {
		_, err = tx.Exec(ctx, `UPDATE dns_zones SET is_default=true WHERE id=(SELECT id FROM dns_zones candidate
			WHERE candidate.scope_id=$1 AND NOT candidate.allocation_disabled AND candidate.provider_id=ANY($2)
			AND NOT EXISTS(SELECT 1 FROM dns_zones current WHERE current.scope_id=$1 AND current.is_default)
			ORDER BY candidate.created_at,candidate.id LIMIT 1)`, tenant.scopeID, copies)
	}
	return conflict, err
}

// PlatformCredentials decrypts the default DNS account's credentials for
// 记录修复 / 清除CDN无关解析 provider listings. The caller clears the returned map.
func (s *Service) PlatformCredentials(ctx context.Context) (string, map[string]string, error) {
	_, doc, err := loadPlatformDocument(ctx, s.store.pool, false)
	if err != nil {
		return "", nil, err
	}
	return s.PlatformAccountCredentials(ctx, doc.DefaultAccountID)
}

// PlatformZoneNames returns the platform CNAME domains by id.
func (s *Store) PlatformZoneNames(ctx context.Context) (map[uuid.UUID]string, error) {
	_, doc, err := loadPlatformDocument(ctx, s.pool, false)
	if err != nil {
		return nil, err
	}
	result := make(map[uuid.UUID]string, len(doc.Zones))
	for _, zone := range doc.Zones {
		result[platformZoneIdentity(zone)] = zone.Name
	}
	return result, nil
}

func (s *Service) PlatformZoneNames(ctx context.Context) (map[uuid.UUID]string, error) {
	if s == nil || s.store == nil || ctx == nil {
		return nil, ErrInvalidInput
	}
	return s.store.PlatformZoneNames(ctx)
}

// PlatformZoneApex returns the hosted domain of a platform CNAME domain
// (migration 473). A domain saved before 473 has none: it is looked up from
// the platform DNS account once and written back to the platform document
// and its tenant copies. dnsproviderremote.CodeZoneNotHosted: the account
// hosts neither the domain nor a parent of it.
func (s *Service) PlatformZoneApex(ctx context.Context, zoneID uuid.UUID, providerType string,
	credentials map[string]string) (string, error) {
	if s == nil || s.store == nil || ctx == nil {
		return "", ErrInvalidInput
	}
	_, doc, err := loadPlatformDocument(ctx, s.store.pool, false)
	if err != nil {
		return "", err
	}
	var zone *platformZoneV
	for index := range doc.Zones {
		if doc.Zones[index].ID == zoneID || platformZoneIdentity(doc.Zones[index]) == zoneID {
			zone = &doc.Zones[index]
		}
	}
	if zone == nil {
		return "", ErrNotFound
	}
	if zone.ProviderZoneApex != "" {
		return zone.ProviderZoneApex, nil
	}
	if s.apex == nil {
		return "", ErrProviderVerificationUnavailable
	}
	apex, err := s.apex.ResolveZoneApex(ctx, providerType, credentials, zone.Name)
	if err != nil {
		return "", err
	}
	name := zone.Name
	err = pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		scopeID, locked, err := loadPlatformDocument(ctx, tx, true)
		if err != nil {
			return err
		}
		for index := range locked.Zones {
			if (locked.Zones[index].ID == zoneID || platformZoneIdentity(locked.Zones[index]) == zoneID) && locked.Zones[index].Name == name && locked.Zones[index].ProviderZoneApex == "" {
				locked.Zones[index].ProviderZoneApex = apex
				if err := savePlatformDocument(ctx, tx, scopeID, locked); err != nil {
					return err
				}
			}
		}
		scopes, err := tenantScopes(ctx, tx)
		if err != nil {
			return err
		}
		copies := make([]uuid.UUID, len(scopes))
		for index, scope := range scopes {
			copies[index] = PlatformZoneCopyID(scope, platformZoneIdentity(*zone))
		}
		_, err = tx.Exec(ctx, `UPDATE dns_zones SET provider_zone_apex=$3
			WHERE id = ANY($1) AND name=$2 AND provider_zone_apex IS NULL`, copies, name, apex)
		return err
	})
	return apex, err
}

// PlatformTenantCopies returns the tenant scopes holding a provider copy with
// the copy's provider id (for 记录修复 / 清除CDN无关解析).
func (s *Service) PlatformTenantCopies(ctx context.Context) ([]PlatformTenant, error) {
	if s == nil || s.store == nil || ctx == nil {
		return nil, ErrInvalidInput
	}
	return s.store.PlatformTenants(ctx)
}
