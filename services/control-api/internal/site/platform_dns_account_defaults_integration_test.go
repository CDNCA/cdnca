package site

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/dnsacme"
	"github.com/google/uuid"
)

func TestPlatformDNSAccountDefaultsPreserveExistingZones(t *testing.T) {
	pool := trustMigratedPool(t)
	ctx := t.Context()
	manager := addonSiteInsertPlatformActor(t, pool, "defaults-dns-admin")
	addonSiteAssignSubscriptionRole(t, pool, manager.ScopeID, manager.UserID, "defaults-dns-platform", "platform.admin")
	tenant := addonSiteInsertSubscriptionTenant(t, pool, "Default DNS tenant", "defaults-dns-owner")
	cipher, err := dnsacme.NewAESGCMCredentialCipher("defaults-v1", bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	dns := dnsacme.NewServiceWithClockAndVerifier(dnsacme.NewStore(pool), cipher, acceptCredentials{}, time.Now)
	actor := dnsacme.Actor{UserID: manager.UserID, ScopeID: manager.ScopeID, ScopeKind: "platform"}
	config, err := dns.SavePlatformConfig(ctx, actor, dnsacme.SavePlatformConfigRequest{ProviderType: "cloudflare",
		Credentials: map[string]string{"api_token": "first-token"}, TTL: 600, ExpectedRevision: 1,
		IdempotencyKey: "defaults-config", RequestID: "defaults-config"})
	if err != nil {
		t.Fatal(err)
	}
	accounts, err := dns.ListPlatformAccounts(ctx, actor)
	if err != nil || len(accounts) != 1 || !accounts[0].IsDefault || !accounts[0].SecretSaved {
		t.Fatalf("configuration save must list its account: %+v %v", accounts, err)
	}
	first, err := dns.CreatePlatformZone(ctx, actor, dnsacme.PlatformZoneRequest{Name: "first.example",
		IdempotencyKey: "defaults-first", RequestID: "defaults-first"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := dns.SavePlatformAccount(ctx, actor, dnsacme.PlatformAccountRequest{Name: "DNSPod", ProviderType: "dnspod_cn",
		Credentials: map[string]string{"dp_id": "1", "dp_key": "second-key"}, IdempotencyKey: "defaults-second", RequestID: "defaults-second"})
	if err != nil {
		t.Fatal(err)
	}
	request := dnsacme.PlatformAccountRequest{ID: second.ID, ExpectedRevision: second.Revision,
		IdempotencyKey: "defaults-select", RequestID: "defaults-select"}
	config, err = dns.SetDefaultPlatformAccount(ctx, actor, request)
	if err != nil || config.ProviderType != "dnspod_cn" || config.AccountID != second.ID {
		t.Fatalf("selected default: %+v %v", config, err)
	}
	if _, err = dns.SetDefaultPlatformAccount(ctx, actor, request); err != nil {
		t.Fatalf("default replay: %v", err)
	}
	bad := request
	bad.IdempotencyKey, bad.RequestID, bad.ExpectedRevision = "defaults-stale", "defaults-stale", second.Revision+1
	if _, err = dns.SetDefaultPlatformAccount(ctx, actor, bad); !errors.Is(err, dnsacme.ErrRevisionConflict) {
		t.Fatalf("stale account: %v", err)
	}
	if _, err = dns.SetDefaultPlatformAccount(ctx, dnsacme.Actor{UserID: tenant.userID, ScopeID: tenant.scopeID, ScopeKind: "tenant"}, request); !errors.Is(err, dnsacme.ErrPlatformOnly) {
		t.Fatalf("tenant selected installation default: %v", err)
	}
	next, err := dns.CreatePlatformZone(ctx, actor, dnsacme.PlatformZoneRequest{Name: "next.example",
		IdempotencyKey: "defaults-next", RequestID: "defaults-next"})
	if err != nil || next.AccountID == nil || *next.AccountID != second.ID {
		t.Fatalf("new domain default: %+v %v", next, err)
	}
	var firstProvider uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT provider_id FROM dns_zones WHERE scope_id=$1 AND id=$2`, tenant.scopeID,
		dnsacme.PlatformZoneCopyID(tenant.scopeID, first.ID)).Scan(&firstProvider); err != nil {
		t.Fatal(err)
	}
	if firstProvider != dnsacme.PlatformProviderCopyID(tenant.scopeID) {
		t.Fatal("default selection moved an existing domain")
	}
	config, err = dns.SavePlatformConfig(ctx, actor, dnsacme.SavePlatformConfigRequest{ProviderType: "dnspod_cn", TTL: 900,
		ExpectedRevision: config.Revision, IdempotencyKey: "defaults-save-current", RequestID: "defaults-save-current"})
	if err != nil || config.ProviderType != "dnspod_cn" || config.TTL != 900 {
		t.Fatalf("save selected account: %+v %v", config, err)
	}
	accounts, err = dns.ListPlatformAccounts(ctx, actor)
	if err != nil || len(accounts) != 2 || accounts[0].IsDefault || !accounts[1].IsDefault {
		t.Fatalf("default list: %+v %v", accounts, err)
	}
}
