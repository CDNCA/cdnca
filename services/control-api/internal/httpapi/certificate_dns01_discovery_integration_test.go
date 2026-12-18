package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/dnsacme"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsproviderremote"
	"github.com/cdnca/cdnca/services/control-api/internal/entitlementguard"
	"github.com/cdnca/cdnca/services/control-api/internal/identity"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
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

type pausedCertificateLookup struct {
	started chan struct{}
	resume  chan struct{}
}

func (p pausedCertificateLookup) ResolveZoneApex(ctx context.Context, _ string, _ map[string]string, _ string) (string, error) {
	close(p.started)
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-p.resume:
		return "example.net", nil
	}
}

func TestCertificateDNS01VerifiedAccountFindsHostedZone(t *testing.T) {
	observer := isolatedTestPool(t)
	cfg := observer.Config()
	cfg.MaxConns = 1
	cfg.ConnConfig.RuntimeParams["application_name"] = "dns01-" + uuid.NewString()
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	hash, err := identity.HashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	store := identity.NewStore(pool)
	admin, err := store.BootstrapPlatformUser(t.Context(), "zone-admin", "Zone Admin", hash, "zone-bootstrap")
	if err != nil {
		t.Fatal(err)
	}
	const signingSecret = "dns-zone-integration-secret-at-least-thirty-two"
	tokens, err := identity.NewTokenManager(signingSecret, 5*time.Minute)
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

	for _, fixture := range []string{
		"new", "platform", "existing", "unhosted", "limited-key", "slow", "rotate", "revoke", "permission", "cancel",
		"key-valid", "key-revoke", "key-rotate", "key-expire", "key-no-dns", "key-no-cert", "key-ip",
		"hold-logout", "hold-session-expiry", "hold-access-expiry", "hold-admin", "hold-admin-logout", "hold-admin-role",
		"peer-identical", "peer-changed", "peer-permission", "peer-logout",
	} {
		t.Run(fixture, func(t *testing.T) {
			tenant := insertDNSTenant(t, pool, "zone-"+fixture, "owner-"+fixture, hash,
				[]string{"dns.read", "dns.manage", "certificates.read", "certificates.manage", "api_keys.self.manage"})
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
			switch fixture {
			case "limited-key":
				issued := createSelfAPIKey(t, client, server.URL, token, "zone-api-key", map[string]any{
					"name": "certificates only", "scopes": []string{"certificates.manage"},
					"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
				})
				submit := func() *http.Response {
					return apiKeyRequest(t, client, http.MethodPost, server.URL+"/v1/certificate-orders", body, "",
						issued.Key.KeyID+"."+issued.Secret, "limited-order", "", "limited-dns01")
				}
				denied := submit()
				defer denied.Body.Close()
				assertError(t, denied, http.StatusForbidden, "permission_denied", "")
				if resolver.calls.Load() != callsBeforeOrder {
					t.Fatal("certificate-only key reached the DNS provider")
				}
				createDNSZone(t, client, server.URL, token, "owner-zone", createDNSZoneRequest{ProviderID: provider.ID.String(), Name: apex})
				var first, replay dnsacme.CertificateOrder
				for _, dest := range []*dnsacme.CertificateOrder{&first, &replay} {
					resp := submit()
					decodeResponse(t, resp, http.StatusAccepted, dest)
					resp.Body.Close()
				}
				if first.ID == uuid.Nil || first.ID != replay.ID {
					t.Fatal("certificate-only key cannot reuse an existing zone idempotently")
				}
				return
			case "slow", "rotate", "revoke", "permission", "cancel",
				"hold-logout", "hold-session-expiry", "hold-access-expiry", "hold-admin", "hold-admin-logout", "hold-admin-role",
				"peer-identical", "peer-changed", "peer-permission", "peer-logout",
				"key-valid", "key-revoke", "key-rotate", "key-expire", "key-no-dns", "key-no-cert", "key-ip":
				pause := pausedCertificateLookup{started: make(chan struct{}), resume: make(chan struct{})}
				if strings.HasPrefix(fixture, "hold-admin") {
					insertApprovalPlatformUser(t, pool, admin.ScopeID, fixture, hash, "certificates.manage", "dns.manage")
					token = loginForScope(t, client, server.URL, fixture, admin.ScopeID).AccessToken
					body.TargetScopeID = tenant.scopeID.String()
				}
				userID, scopeID, sessionID, err := tokens.Parse(token)
				if err != nil {
					t.Fatal(err)
				}
				var accessExpiry time.Time
				if fixture == "hold-access-expiry" {
					short, err := identity.NewTokenManager(signingSecret, 2*time.Second)
					if err != nil {
						t.Fatal(err)
					}
					token, accessExpiry, err = short.Mint(userID, scopeID, sessionID)
					if err != nil {
						t.Fatal(err)
					}
				}
				var expired atomic.Bool
				handler := New(pool, auth, Config{
					APIKeyPepper: bytes.Repeat([]byte{0x52}, 32), EntitlementTrust: trust, DNSCredentialCipher: cipher,
					DNSProviderVerifier: &platformCredentialVerifier{}, DNSZoneApexResolver: pause,
					Now: func() time.Time {
						if expired.Load() {
							return time.Now().Add(2 * time.Hour)
						}
						return time.Now()
					},
				}).Handler()
				payload, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/certificate-orders", bytes.NewReader(payload))
				req.Header.Set("Authorization", "Bearer "+token)
				var keyURL string
				if strings.HasPrefix(fixture, "key-") {
					issued := createSelfAPIKey(t, client, server.URL, token, "zone-api-key", map[string]any{
						"name": "dns01", "scopes": []string{"certificates.manage", "dns.manage"},
						"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
					})
					req.Header.Set("Authorization", "CdncaKey "+issued.Key.KeyID+"."+issued.Secret)
					keyURL = server.URL + "/v1/account/api-keys/" + issued.Key.ID.String()
					if fixture == "key-valid" {
						foreign := body
						foreign.TargetScopeID = uuid.NewString()
						denied := apiKeyRequest(t, client, http.MethodPost, server.URL+"/v1/certificate-orders", foreign, "",
							issued.Key.KeyID+"."+issued.Secret, "foreign-order", "", "foreign-dns01")
						assertError(t, denied, http.StatusForbidden, "permission_denied", "")
						denied.Body.Close()
						if resolver.calls.Load() != callsBeforeOrder {
							t.Fatal("cross-tenant key reached zone discovery")
						}
					}
				}
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Idempotency-Key", "paused-order")
				rec := httptest.NewRecorder()
				done := make(chan struct{})
				go func() {
					defer close(done)
					handler.ServeHTTP(rec, req)
				}()
				select {
				case <-pause.started:
				case <-done:
					t.Fatalf("discovery never started, status %d", rec.Code)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				var winner dnsacme.CertificateOrder
				if strings.HasPrefix(fixture, "peer-") {
					// This second request completes while the first resolver is paused.
					peer := body
					if fixture == "peer-changed" {
						peer.AutoRenew = !body.AutoRenew
					}
					winner = createCertificateOrder(t, client, server.URL, token, "paused-order", peer)
					if winner.ID == uuid.Nil || resolver.calls.Load()-callsBeforeOrder != 1 || pool.Stat().AcquiredConns() != 0 {
						t.Fatal("expected the peer to discover the zone and release the only connection")
					}
				}
				probe, stop := context.WithTimeout(t.Context(), 750*time.Millisecond)
				defer stop()
				switch fixture {
				case "slow":
					var idle int
					if err := observer.QueryRow(probe, `SELECT count(*) FROM pg_stat_activity
						WHERE datname=current_database() AND application_name=$1 AND state='idle in transaction'`,
						cfg.ConnConfig.RuntimeParams["application_name"]).Scan(&idle); err != nil {
						t.Fatal(err)
					}
					busy := pool.Stat().AcquiredConns()
					other := *client
					other.Timeout = 500 * time.Millisecond
					start := time.Now()
					resp, err := performSiteRequest(&other, http.MethodGet, server.URL+"/v1/certificate-orders", nil, token, "", "")
					t.Logf("resolver paused: acquired=%d idle_in_transaction=%d list_time=%s", busy, idle, time.Since(start))
					if resp != nil {
						resp.Body.Close()
					}
					if err != nil || resp.StatusCode != http.StatusOK || busy != 0 || idle != 0 {
						t.Errorf("discovery blocked independent work: %v", err)
					}
				case "rotate":
					_, err = observer.Exec(probe, `UPDATE dns_providers SET credential_ciphertext=$1,revision=revision+1
						WHERE id=$2`, bytes.Repeat([]byte{2}, 80), provider.ID)
				case "revoke":
					_, err = observer.Exec(probe, `UPDATE dns_providers SET status='disabled',revision=revision+1 WHERE id=$1`, provider.ID)
				case "permission", "peer-permission", "hold-admin-role":
					_, err = observer.Exec(probe, `DELETE FROM role_assignments WHERE scope_id=$1 AND user_id=$2`, scopeID, userID)
				case "hold-logout", "hold-admin-logout", "peer-logout":
					_, err = observer.Exec(probe, `UPDATE auth_sessions SET revoked_at=now(),revocation_reason='logout' WHERE id=$1`, sessionID)
				case "hold-session-expiry":
					_, err = observer.Exec(probe, `UPDATE auth_sessions SET expires_at=clock_timestamp() WHERE id=$1`, sessionID)
				case "hold-access-expiry":
					<-time.After(time.Until(accessExpiry))
				case "key-revoke", "key-rotate", "key-no-dns", "key-no-cert", "key-ip":
					method, path, fields := http.MethodPatch, keyURL, map[string]any{"name": "dns01"}
					switch fixture {
					case "key-revoke", "key-rotate":
						method, path, fields = http.MethodPost, keyURL+"/"+strings.TrimPrefix(fixture, "key-"), map[string]any{}
					case "key-no-dns":
						fields["scopes"] = []string{"certificates.manage"}
					case "key-no-cert":
						fields["scopes"] = []string{"dns.manage"}
					case "key-ip":
						fields["scopes"] = []string{"certificates.manage", "dns.manage"}
						fields["ip_allowlist"] = []string{"203.0.113.0/24"}
					}
					change := apiKeyRequest(t, client, method, path, fields, token, "", "key-change", `"1"`, "key-change")
					change.Body.Close()
					if change.StatusCode != http.StatusOK {
						t.Fatalf("changing the key returned %d", change.StatusCode)
					}
				case "key-expire":
					expired.Store(true)
				case "cancel":
					cancel()
				}
				if fixture != "cancel" {
					close(pause.resume)
				}
				<-done
				if err != nil {
					t.Fatalf("concurrent provider/permission change failed: %v", err)
				}
				resp := rec.Result()
				defer resp.Body.Close()
				if winner.ID != uuid.Nil || fixture == "hold-admin" {
					var orders, zones, queued, audits, completed int
					if err := observer.QueryRow(t.Context(), `SELECT
						(SELECT count(*) FROM certificate_orders WHERE scope_id=$1 AND created_by_user_id=$2),
						(SELECT count(*) FROM dns_zones WHERE scope_id=$1 AND provider_id=$3),
						(SELECT count(*) FROM dns_acme_outbox WHERE scope_id=$1),
						(SELECT count(*) FROM audit_events WHERE scope_id=$1 AND actor_user_id=$2
							AND result='success' AND action IN ('dns.zone.create','certificate.order.create')),
						(SELECT count(*) FROM dns_acme_write_requests WHERE target_scope_id=$1
							AND operation='certificate.order.create' AND completed_at IS NOT NULL)`,
						tenant.scopeID, userID, provider.ID).Scan(&orders, &zones, &queued, &audits, &completed); err != nil {
						t.Fatal(err)
					}
					t.Logf("late request status=%d orders=%d zones=%d queued=%d audits=%d completed=%d", resp.StatusCode, orders, zones, queued, audits, completed)
					if orders != 1 || zones != 1 || queued != 1 || audits != 2 || completed != 1 {
						t.Fatal("unexpected writes after zone discovery")
					}
					switch fixture {
					case "peer-permission":
						assertError(t, resp, http.StatusForbidden, "permission_denied", "")
					case "peer-logout":
						assertError(t, resp, http.StatusUnauthorized, "invalid_session", "")
					case "peer-changed":
						assertError(t, resp, http.StatusConflict, "idempotency_conflict", "")
					default:
						var result dnsacme.CertificateOrder
						decodeResponse(t, resp, http.StatusAccepted, &result)
						if result.ScopeID != tenant.scopeID || winner.ID != uuid.Nil && result.ID != winner.ID {
							t.Fatal("incorrect target or duplicate order")
						}
					}
					return
				}
				switch fixture {
				case "slow", "key-valid":
					if resp.StatusCode != http.StatusAccepted {
						t.Fatalf("order status %d", resp.StatusCode)
					}
					return
				case "rotate":
					assertError(t, resp, http.StatusConflict, "version_conflict", "")
				case "revoke":
					assertError(t, resp, http.StatusConflict, "provider_disabled", "")
				case "hold-logout", "hold-admin-logout", "hold-session-expiry", "hold-access-expiry":
					if resp.StatusCode != http.StatusUnauthorized {
						t.Errorf("expected revoked or expired session to return 401, got %d", resp.StatusCode)
					} else {
						assertError(t, resp, http.StatusUnauthorized, "invalid_session", "")
					}
				case "permission", "hold-admin-role", "key-revoke", "key-rotate", "key-expire", "key-no-dns", "key-no-cert", "key-ip":
					assertError(t, resp, http.StatusForbidden, "permission_denied", "")
				}
				var writes int
				if err := observer.QueryRow(t.Context(), `SELECT
					(SELECT count(*) FROM dns_zones WHERE scope_id=$1) +
					(SELECT count(*) FROM certificate_orders WHERE scope_id=$1) +
					(SELECT count(*) FROM dns_acme_outbox WHERE scope_id=$1) +
					(SELECT count(*) FROM audit_events WHERE scope_id=$1 AND action IN ('dns.zone.create','certificate.order.create') AND result='success') +
					(SELECT count(*) FROM dns_acme_write_requests WHERE target_scope_id=$1 AND operation='certificate.order.create')`,
					tenant.scopeID).Scan(&writes); err != nil || writes != 0 {
					t.Fatalf("writes after discarded lookup=%d err=%v", writes, err)
				}
				return
			}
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
