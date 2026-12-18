package httpapi

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/dnsacme"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsproviderremote"
	"github.com/cdnca/cdnca/services/control-api/internal/entitlementguard"
	"github.com/cdnca/cdnca/services/control-api/internal/identity"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type countedCertificateZoneResolver struct {
	dnsproviderremote.ZoneApexResolver
	calls atomic.Int32
}

func (r *countedCertificateZoneResolver) ResolveZoneApex(
	ctx context.Context, providerType string, credentials map[string]string, zone string,
) (string, error) {
	r.calls.Add(1)
	return r.ZoneApexResolver.ResolveZoneApex(ctx, providerType, credentials, zone)
}

func TestCertificateDNS01VerifiedAccountFindsHostedZone(t *testing.T) {
	pool := isolatedTestPool(t)
	hash, err := identity.HashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	store := identity.NewStore(pool)
	if _, err := store.BootstrapPlatformUser(t.Context(), "zone-admin", "Zone Admin", hash, "zone-bootstrap"); err != nil {
		t.Fatal(err)
	}
	tokens, err := identity.NewTokenManager("dns-zone-integration-secret-at-least-thirty-two", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := identity.NewService(store, tokens, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := dnsacme.NewAESGCMCredentialCipher("zone-test", bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	key := newSiteTestKey(t, "zone-test-key")
	trust := newSiteTestTrust(t, key)
	installSiteTestEntitlement(t, pool, trust, time.Now(), siteTestLeaseOptions{
		serial: 1, limit: 100, key: key, extraFeatures: []string{entitlementguard.FeatureCertificatesIssue},
	})
	const apex = "example.net"
	resolver := &countedCertificateZoneResolver{ZoneApexResolver: hostedDomainsResolver{hosted: []string{apex}}}
	server := httptest.NewServer(New(pool, auth, Config{
		APIKeyPepper: bytes.Repeat([]byte{0x52}, 32), EntitlementTrust: trust, DNSCredentialCipher: cipher,
		DNSProviderVerifier: &platformCredentialVerifier{}, DNSZoneApexResolver: resolver,
	}).Handler())
	t.Cleanup(server.Close)
	client := server.Client()

	for _, fixture := range []string{"new", "platform", "existing", "unhosted"} {
		t.Run(fixture, func(t *testing.T) {
			tenant := insertDNSTenant(t, pool, "zone-"+fixture, "owner-"+fixture, hash,
				[]string{"dns.read", "dns.manage", "certificates.read", "certificates.manage"})
			token := loginForScope(t, client, server.URL, tenant.username, tenant.scopeID).AccessToken
			copyID := dnsacme.PlatformProviderCopyID(tenant.scopeID)
			if fixture == "platform" {
				if _, err := pool.Exec(t.Context(), `WITH copy AS (
					INSERT INTO dns_providers(id,scope_id,name,provider_type,credential_key_id,credential_ciphertext,
						status,managed_by,created_by_user_id,updated_by_user_id)
					VALUES($1,$2,'CNAME','cloudflare','zone-test',$3,'verified','platform',$4,$4) RETURNING id,scope_id
				) INSERT INTO dns_zones(id,scope_id,provider_id,name,created_by_user_id,updated_by_user_id,is_default)
					SELECT gen_random_uuid(),scope_id,id,$5,$4,$4,true FROM copy`,
					copyID, tenant.scopeID, bytes.Repeat([]byte{1}, 32), tenant.userID, apex); err != nil {
					t.Fatal(err)
				}
			}
			provider := createDNSProvider(t, client, server.URL, token, "own-create", createDNSProviderRequest{
				Name: "Own", ProviderType: "cloudflare", Credentials: map[string]string{"api_token": "test-only"},
			})
			response := siteRequest(t, client, http.MethodPost, server.URL+"/v1/dns/providers/"+provider.ID.String()+"/verify",
				nil, token, "own-verify", `"1"`)
			var verified dnsacme.Provider
			decodeResponse(t, response, http.StatusOK, &verified)
			response.Body.Close()
			if verified.ID != provider.ID || verified.Status != dnsacme.ProviderStatusVerified {
				t.Fatal("own provider not verified")
			}
			if fixture == "existing" {
				createDNSZone(t, client, server.URL, token, "own-zone", createDNSZoneRequest{ProviderID: provider.ID.String(), Name: apex})
			}
			body := createCertificateOrderRequest{DNSProviderID: provider.ID.String(), Domains: []string{"www." + apex, "*.www." + apex},
				ChallengeType: "dns-01", AutoRenew: true}
			if fixture == "unhosted" {
				body.Domains = []string{"www.other.net", "*.www.other.net"}
			}
			if fixture == "platform" {
				forbidden := body
				forbidden.DNSProviderID = copyID.String()
				callsBeforeForbidden := resolver.calls.Load()
				resp := siteRequest(t, client, http.MethodPost, server.URL+"/v1/certificate-orders", forbidden, token, "copy-order", "")
				assertError(t, resp, http.StatusConflict, "dns_provider_platform_managed", "")
				resp.Body.Close()
				if got := resolver.calls.Load() - callsBeforeForbidden; got != 0 {
					t.Fatalf("platform DNS copy rejection made %d hosted-zone API calls, want 0", got)
				}
			}
			callsBeforeOrder := resolver.calls.Load()
			if fixture == "unhosted" {
				resp := siteRequest(t, client, http.MethodPost, server.URL+"/v1/certificate-orders", body, token, "unhosted-order", "")
				assertError(t, resp, http.StatusUnprocessableEntity, "certificate_dns_zone_unavailable", "")
				resp.Body.Close()
				if got := resolver.calls.Load() - callsBeforeOrder; got != 1 {
					t.Fatalf("unhosted DNS-01 order made %d hosted-zone API calls, want one discovery", got)
				}
				var zoneCount int
				if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM dns_zones WHERE scope_id=$1 AND provider_id=$2`,
					tenant.scopeID, provider.ID).Scan(&zoneCount); err != nil {
					t.Fatal(err)
				}
				if zoneCount != 0 {
					t.Fatalf("unhosted DNS-01 request created %d tenant DNS zones, want 0", zoneCount)
				}
				return
			}
			order := createCertificateOrder(t, client, server.URL, token, "own-order", body)
			replay := createCertificateOrder(t, client, server.URL, token, "own-order", body)
			if order.Status != "pending" || order.DNSProviderID == nil || *order.DNSProviderID != provider.ID || replay.ID != order.ID {
				t.Fatal("order was not accepted idempotently with the tenant's own account")
			}
			wantOrderCalls := int32(1)
			if fixture == "existing" {
				wantOrderCalls = 0
			}
			if got := resolver.calls.Load() - callsBeforeOrder; got != wantOrderCalls {
				t.Fatalf("hosted-zone API calls for %s DNS-01 order and replay = %d, want %d",
					fixture, got, wantOrderCalls)
			}
			tx, err := pool.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(t.Context())
			zoneID, _, found, err := dnsacme.ManagedZoneFor(t.Context(), tx, tenant.scopeID, provider.ID, order.Domains)
			if err != nil || !found || zoneID == uuid.Nil {
				t.Fatalf("dispatcher cannot resolve an owned zone: found=%t err=%v", found, err)
			}
			var allocationDisabled bool
			if err := tx.QueryRow(t.Context(), `SELECT allocation_disabled FROM dns_zones WHERE id=$1`, zoneID).
				Scan(&allocationDisabled); err != nil {
				t.Fatal(err)
			}
			if fixture == "platform" && !allocationDisabled {
				t.Fatal("same-name tenant zone must stay outside CNAME allocation")
			}
			if fixture != "platform" && allocationDisabled {
				t.Fatal("a nonconflicting account zone was unnecessarily disabled for CNAME allocation")
			}
			var defaultOwner uuid.UUID
			err = tx.QueryRow(t.Context(), `SELECT provider_id FROM dns_zones WHERE scope_id=$1 AND is_default`, tenant.scopeID).Scan(&defaultOwner)
			if fixture == "new" && err == pgx.ErrNoRows {
				return
			}
			if err != nil || (fixture == "platform" && defaultOwner != copyID) || (fixture == "existing" && defaultOwner != provider.ID) || fixture == "new" {
				t.Fatalf("DNS-01 changed the CNAME default: %v", err)
			}
		})
	}
}
