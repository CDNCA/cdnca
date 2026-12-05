package site

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/database"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsacme"
)

func TestPlatformDNSForceDeleteRegeneratesOnAvailableZone(t *testing.T) {
	for _, scenario := range []struct{ withPackage, randomRecovery bool }{{false, false}, {true, false}, {true, true}} {
		t.Run(fmt.Sprintf("package=%t/random=%t", scenario.withPackage, scenario.randomRecovery), func(t *testing.T) {
			f := newCNAMELabelFixture(t)
			ctx := t.Context()
			if _, err := f.pool.Exec(ctx, `DELETE FROM dns_zones WHERE scope_id=$1`, f.tenant.scopeID); err != nil {
				t.Fatal(err)
			}
			cipher, err := dnsacme.NewAESGCMCredentialCipher("force-delete-v1", bytes.Repeat([]byte{9}, 32))
			if err != nil {
				t.Fatal(err)
			}
			dns := dnsacme.NewServiceWithClockAndVerifier(dnsacme.NewStore(f.pool), cipher, acceptCredentials{}, time.Now)
			actor := dnsacme.Actor{UserID: f.manager.UserID, ScopeID: f.manager.ScopeID, ScopeKind: "platform"}
			if _, err := dns.SavePlatformConfig(ctx, actor, dnsacme.SavePlatformConfigRequest{ProviderType: "cloudflare",
				Credentials: map[string]string{"api_token": "force-token"}, TTL: 600, ExpectedRevision: 1,
				IdempotencyKey: "force-config", RequestID: "force-config"}); err != nil {
				t.Fatal(err)
			}
			old, err := dns.CreatePlatformZone(ctx, actor, dnsacme.PlatformZoneRequest{Name: "cdn.cdnca.com",
				IdempotencyKey: "force-old", RequestID: "force-old"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := dns.CreatePlatformZone(ctx, actor, dnsacme.PlatformZoneRequest{Name: "next.example",
				IdempotencyKey: "force-next", RequestID: "force-next"}); err != nil {
				t.Fatal(err)
			}
			recoveryDomain := ".next.example"
			if scenario.randomRecovery {
				random := true
				if _, err := dns.CreatePlatformZone(ctx, actor, dnsacme.PlatformZoneRequest{Name: "third.example", RandomAllocation: &random,
					IdempotencyKey: "force-third", RequestID: "force-third"}); err != nil {
					t.Fatal(err)
				}
				recoveryDomain = ".third.example"
			}
			f.intents.UsePlatformDNS(dns)
			var site Site
			packageName := ""
			if scenario.withPackage {
				packageName = "Business"
				product, subscription := f.openSharedPackage(t, "", "force-subscription")
				site = f.createPackageSite(t, "force-test.example", product, subscription)
			} else {
				site = f.createSite(t, "force-test.example")
			}
			if state, code := f.runIntent(t, *site.CNAMETaskID); state != "succeeded" {
				t.Fatalf("allocate: %s %s", state, code)
			}
			f.completeAllocation(t, site.ID)
			before, _ := f.claimHostname(t, site.ID)
			request := dnsacme.PlatformZoneRequest{ID: old.ID, ExpectedRevision: old.Revision,
				IdempotencyKey: "force-delete", RequestID: "force-delete"}
			if err := dns.DeletePlatformZone(ctx, actor, request); !errors.Is(err, dnsacme.ErrPlatformZoneInUse) {
				t.Fatalf("normal deletion: %v", err)
			}
			request.Force = true
			if err := dns.DeletePlatformZone(ctx, dnsacme.Actor{ScopeID: f.tenant.scopeID, UserID: f.tenant.userID, ScopeKind: "tenant"}, request); !errors.Is(err, dnsacme.ErrPlatformOnly) {
				t.Fatalf("tenant force deletion: %v", err)
			}
			if err := dns.DeletePlatformZone(ctx, actor, request); err != nil {
				t.Fatalf("force deletion: %v", err)
			}
			if err := dns.DeletePlatformZone(ctx, actor, request); err != nil {
				t.Fatalf("deletion replay: %v", err)
			}
			config, err := dns.PlatformConfig(ctx, actor)
			if err != nil || config.Sync.Error != "" {
				t.Fatalf("sync after retirement: %+v %v", config, err)
			}
			current, err := f.service.Get(ctx, f.owner, site.ID)
			if err != nil || current.CNAMEState == nil || *current.CNAMEState != "failed" || current.CNAMEFailureCode == nil || *current.CNAMEFailureCode != "cname_zone_reassigned" {
				t.Fatalf("reassignment projection: %+v %v", current, err)
			}
			updated, err := f.service.Update(ctx, f.owner, UpdateRequest{ID: site.ID, ExpectedRevision: current.Revision,
				Fields: SiteFields{Domains: current.Domains, HTTPPorts: []string{"80"}, Origins: []string{"192.0.2.1"},
					Enabled: false, Status: StatusDisabled, CNAMERegenerate: true,
					PackageID: current.PackageID, PackageSubscriptionID: current.PackageSubscriptionID, PackageName: packageName},
				IdempotencyKey: "force-regenerate", RequestID: "force-regenerate"})
			if err != nil || updated.Site.CNAMETaskID == nil {
				t.Fatalf("regenerate request: task=%v error=%#v", updated.Site.CNAMETaskID, err)
			}
			if state, code := f.runIntent(t, *updated.Site.CNAMETaskID); state != "succeeded" {
				t.Fatalf("regenerate: %s %s", state, code)
			}
			f.completeAllocation(t, site.ID)
			after, _ := f.claimHostname(t, site.ID)
			if !strings.HasSuffix(after, recoveryDomain) || after == before {
				t.Fatalf("replacement CNAME: %s -> %s", before, after)
			}
			settled, err := f.service.Get(ctx, f.owner, site.ID)
			if err != nil {
				t.Fatal(err)
			}
			if scenario.randomRecovery {
				_, err := f.service.Update(ctx, f.owner, UpdateRequest{ID: site.ID, ExpectedRevision: settled.Revision,
					Fields: SiteFields{Domains: settled.Domains, HTTPPorts: []string{"80"}, Origins: []string{"192.0.2.2"},
						Enabled: false, Status: StatusDisabled, CNAMEDomain: "unrelated.example", PackageID: settled.PackageID,
						PackageSubscriptionID: settled.PackageSubscriptionID, PackageName: packageName},
					IdempotencyKey: "force-forged-domain", RequestID: "force-forged-domain"})
				if err == nil {
					t.Fatal("a recovered site must not select an unrelated CNAME domain")
				}
			}
			saved, err := f.service.Update(ctx, f.owner, UpdateRequest{ID: site.ID, ExpectedRevision: settled.Revision,
				Fields: SiteFields{CNAMEMode: stringValue(settled.CNAMEMode), CNAMEDomain: stringValue(settled.CNAMEDomain),
					CNAMEHostname: stringValue(settled.CNAMEHostname), Domains: settled.Domains, HTTPPorts: []string{"80"}, Origins: []string{"192.0.2.2"},
					Enabled: false, Status: StatusDisabled, PackageID: settled.PackageID,
					PackageSubscriptionID: settled.PackageSubscriptionID, PackageName: packageName},
				IdempotencyKey: "force-save-recovered", RequestID: "force-save-recovered"})
			if err != nil || stringValue(saved.Site.CNAMEState) != "done" || saved.Site.CNAMETaskID == nil ||
				*saved.Site.CNAMETaskID != *settled.CNAMETaskID {
				t.Fatalf("saving a recovered site must keep its CNAME: state=%s error=%v", stringValue(saved.Site.CNAMEState), err)
			}
			var historic int
			if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM cname_hostname_claims WHERE hostname=$1`, before).Scan(&historic); err != nil || historic != 1 {
				t.Fatalf("history lost: %d %v", historic, err)
			}
		})
	}
}

func TestPlatformDNSAccountMovePreservesClaimAuthority(t *testing.T) {
	f := newCNAMELabelFixture(t)
	ctx := t.Context()
	if _, err := f.pool.Exec(ctx, `DELETE FROM dns_zones WHERE scope_id=$1`, f.tenant.scopeID); err != nil {
		t.Fatal(err)
	}
	cipher, err := dnsacme.NewAESGCMCredentialCipher("account-move-v1", bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	dns := dnsacme.NewServiceWithClockAndVerifier(dnsacme.NewStore(f.pool), cipher, acceptCredentials{}, time.Now)
	actor := dnsacme.Actor{UserID: f.manager.UserID, ScopeID: f.manager.ScopeID, ScopeKind: "platform"}
	if _, err := dns.SavePlatformConfig(ctx, actor, dnsacme.SavePlatformConfigRequest{ProviderType: "cloudflare",
		Credentials: map[string]string{"api_token": "move-token"}, TTL: 600, ExpectedRevision: 1,
		IdempotencyKey: "move-config", RequestID: "move-config"}); err != nil {
		t.Fatal(err)
	}
	zone, err := dns.CreatePlatformZone(ctx, actor, dnsacme.PlatformZoneRequest{Name: "move.example",
		IdempotencyKey: "move-zone", RequestID: "move-zone"})
	if err != nil {
		t.Fatal(err)
	}
	f.intents.UsePlatformDNS(dns)
	site := f.createSite(t, "move-test.example")
	if state, code := f.runIntent(t, *site.CNAMETaskID); state != "succeeded" {
		t.Fatalf("allocate: %s %s", state, code)
	}
	f.completeAllocation(t, site.ID)
	before, err := f.intents.Get(ctx, f.tenant.scopeID, site.ID)
	if err != nil {
		t.Fatal(err)
	}
	account, err := dns.SavePlatformAccount(ctx, actor, dnsacme.PlatformAccountRequest{Name: "DNSPod", ProviderType: "dnspod_cn",
		Credentials: map[string]string{"dp_id": "1", "dp_key": "move-key"}, IdempotencyKey: "move-account", RequestID: "move-account"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dns.UpdatePlatformZone(ctx, actor, dnsacme.PlatformZoneRequest{ID: zone.ID, Name: zone.Name, AccountID: &account.ID,
		ExpectedRevision: zone.Revision, IdempotencyKey: "move-transfer", RequestID: "move-transfer"}); err != nil {
		t.Fatal(err)
	}
	config, err := dns.PlatformConfig(ctx, actor)
	if err != nil || config.Sync.Error != "" {
		t.Fatalf("account move must sync despite immutable claims: %+v %v", config, err)
	}
	after, err := f.intents.Get(ctx, f.tenant.scopeID, site.ID)
	if err != nil || after.ZoneID != before.ZoneID || after.ProviderID != before.ProviderID {
		t.Fatalf("previous write authority changed: %+v %v", after, err)
	}
	var newProvider string
	if err := f.pool.QueryRow(ctx, `SELECT provider.provider_type FROM dns_zones zone JOIN dns_providers provider ON provider.id=zone.provider_id
		WHERE zone.scope_id=$1 AND zone.name=$2 AND NOT zone.allocation_disabled`, f.tenant.scopeID, zone.Name).Scan(&newProvider); err != nil || newProvider != "dnspod_cn" {
		t.Fatalf("active domain provider: %s %v", newProvider, err)
	}
	if err := database.Migrate(ctx, f.pool, "down"); err == nil || !strings.Contains(err.Error(), "cannot roll back") {
		t.Fatalf("unsafe migration rollback must be refused: %v", err)
	}
}
