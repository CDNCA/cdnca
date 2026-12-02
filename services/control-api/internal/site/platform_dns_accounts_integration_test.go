package site

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/dnsacme"
	"github.com/google/uuid"
)

// 节点管理 > DNS配置 holds DNS accounts besides the default
// one and each CNAME domain names its account. Every account gets its own
// tenant provider copy; a domain's copy follows its account; an account in use
// cannot be deleted; disconnecting the default account leaves the others.
func TestPlatformDNSAccountsSyncPerAccount(t *testing.T) {
	pool := trustMigratedPool(t)
	ctx := t.Context()
	manager := addonSiteInsertPlatformActor(t, pool, "accounts-admin")
	addonSiteAssignSubscriptionRole(t, pool, manager.ScopeID, manager.UserID, "accounts-platform", "platform.admin")
	tenant := addonSiteInsertSubscriptionTenant(t, pool, "Accounts tenant", "accounts-owner")
	cipher, err := dnsacme.NewAESGCMCredentialCipher("accounts-v1", bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	dns := dnsacme.NewServiceWithClockAndVerifier(dnsacme.NewStore(pool), cipher, acceptCredentials{}, time.Now)
	platform := dnsacme.Actor{UserID: manager.UserID, ScopeID: manager.ScopeID, ScopeKind: "platform"}
	if _, err := dns.SavePlatformConfig(ctx, platform, dnsacme.SavePlatformConfigRequest{ProviderType: "cloudflare",
		Credentials: map[string]string{"api_token": "cf-token"}, TTL: 600, ExpectedRevision: 1,
		IdempotencyKey: "accounts-config", RequestID: "accounts-config"}); err != nil {
		t.Fatalf("save default account: %v", err)
	}
	account, err := dns.SavePlatformAccount(ctx, platform, dnsacme.PlatformAccountRequest{Name: "DNSPod", ProviderType: "dnspod_cn",
		Credentials: map[string]string{"dp_id": "1", "dp_key": "dp-key"}, IdempotencyKey: "accounts-dnspod", RequestID: "accounts-dnspod"})
	if err != nil {
		t.Fatalf("create account: %v", err)
	}
	if account.DisplayID != 1 || !account.SecretSaved || account.Identifiers["dp_id"] != "1" {
		t.Fatalf("account = %+v", account)
	}
	onDefault, err := dns.CreatePlatformZone(ctx, platform, dnsacme.PlatformZoneRequest{Name: "vip1.cname-one.example",
		IdempotencyKey: "accounts-zone-a", RequestID: "accounts-zone-a"})
	if err != nil {
		t.Fatal(err)
	}
	onAccount, err := dns.CreatePlatformZone(ctx, platform, dnsacme.PlatformZoneRequest{Name: "cdn.cname-two.example",
		AccountID: &account.ID, IdempotencyKey: "accounts-zone-b", RequestID: "accounts-zone-b"})
	if err != nil {
		t.Fatal(err)
	}
	if onDefault.AccountID != nil || onAccount.AccountID == nil || *onAccount.AccountID != account.ID {
		t.Fatalf("zone accounts = %v / %v", onDefault.AccountID, onAccount.AccountID)
	}
	unknown := uuid.New()
	if _, err := dns.CreatePlatformZone(ctx, platform, dnsacme.PlatformZoneRequest{Name: "x.example", AccountID: &unknown,
		IdempotencyKey: "accounts-zone-x", RequestID: "accounts-zone-x"}); !errors.Is(err, dnsacme.ErrInvalidInput) {
		t.Fatalf("zone on an unknown account: %v", err)
	}
	if _, err := dns.SyncPlatformTenants(ctx); err != nil {
		t.Fatal(err)
	}

	defaultCopy := dnsacme.PlatformProviderCopyID(tenant.scopeID)
	accountCopy := dnsacme.PlatformAccountCopyID(tenant.scopeID, account.ID)
	copyState := func(id uuid.UUID) (providerType, status, managedBy string) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT provider_type,status,managed_by FROM dns_providers WHERE scope_id=$1 AND id=$2`,
			tenant.scopeID, id).Scan(&providerType, &status, &managedBy); err != nil {
			t.Fatalf("provider copy %s: %v", id, err)
		}
		return
	}
	zoneProvider := func(zone dnsacme.PlatformZone) uuid.UUID {
		t.Helper()
		var provider uuid.UUID
		if err := pool.QueryRow(ctx, `SELECT provider_id FROM dns_zones WHERE scope_id=$1 AND id=$2`,
			tenant.scopeID, dnsacme.PlatformZoneCopyID(tenant.scopeID, zone.ID)).Scan(&provider); err != nil {
			t.Fatalf("zone copy %s: %v", zone.Name, err)
		}
		return provider
	}
	if kind, status, managed := copyState(defaultCopy); kind != "cloudflare" || status != "verified" || managed != "platform" {
		t.Fatalf("default copy = %s %s %s", kind, status, managed)
	}
	if kind, status, managed := copyState(accountCopy); kind != "dnspod_cn" || status != "verified" || managed != "platform" {
		t.Fatalf("account copy = %s %s %s", kind, status, managed)
	}
	if zoneProvider(onDefault) != defaultCopy || zoneProvider(onAccount) != accountCopy {
		t.Fatal("zone copies are not on their accounts' provider copies")
	}
	providerType, credentials, err := dns.PlatformAccountCredentials(ctx, account.ID)
	if err != nil || providerType != "dnspod_cn" || credentials["dp_key"] != "dp-key" {
		t.Fatalf("account credentials = %s %v %v", providerType, credentials, err)
	}

	// The default domain moves to the DNSPod account (no CNAME allocated yet).
	moved, err := dns.UpdatePlatformZone(ctx, platform, dnsacme.PlatformZoneRequest{ID: onDefault.ID, Name: onDefault.Name,
		AccountID: &account.ID, ExpectedRevision: onDefault.Revision, IdempotencyKey: "accounts-move", RequestID: "accounts-move"})
	if err != nil {
		t.Fatalf("move zone: %v", err)
	}
	if zoneProvider(moved) != accountCopy {
		state, _ := dns.PlatformConfig(ctx, platform)
		t.Fatalf("moved zone copy stayed on the default account (sync %+v)", state.Sync)
	}
	accounts, err := dns.ListPlatformAccounts(ctx, platform)
	if err != nil || len(accounts) != 1 || accounts[0].Zones != 2 {
		t.Fatalf("accounts = %+v %v", accounts, err)
	}
	if err := dns.DeletePlatformAccount(ctx, platform, dnsacme.PlatformAccountRequest{ID: account.ID,
		ExpectedRevision: accounts[0].Revision, IdempotencyKey: "accounts-delete", RequestID: "accounts-delete"}); !errors.Is(err, dnsacme.ErrPlatformAccountInUse) {
		t.Fatalf("delete account in use: %v", err)
	}

	// 断开 DNS 服务商 disables the default copy only.
	config, err := dns.PlatformConfig(ctx, platform)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dns.DisconnectPlatformConfig(ctx, platform, dnsacme.DisconnectPlatformConfigRequest{ExpectedRevision: config.Revision,
		IdempotencyKey: "accounts-disconnect", RequestID: "accounts-disconnect"}); err != nil {
		t.Fatal(err)
	}
	if _, status, _ := copyState(defaultCopy); status != "disabled" {
		t.Fatalf("default copy after disconnect = %s", status)
	}
	if _, status, _ := copyState(accountCopy); status != "verified" {
		t.Fatalf("account copy after disconnect = %s", status)
	}
	tenants, err := dns.PlatformTenantCopies(ctx)
	if err != nil || len(tenants) != 1 || tenants[0].ScopeID != tenant.scopeID {
		t.Fatalf("tenant copies = %+v %v", tenants, err)
	}
}
