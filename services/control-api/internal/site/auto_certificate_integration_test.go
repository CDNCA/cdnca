//go:build integration

package site

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/audit"
	"github.com/cdnca/cdnca/services/control-api/internal/certificateasset"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsacme"
	"github.com/cdnca/cdnca/services/control-api/internal/domainownership"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestSiteAutoCertificateOrderLifecycle(t *testing.T) {
	f := &trustFixture{t: t, pool: trustMigratedPool(t), now: time.Now().UTC().Truncate(time.Second)}
	f.clock = func() time.Time { return f.now }
	f.admin = f.insertActor("platform", "cert-admin", "platform_owner", "platform.admin")
	f.a = f.insertActor("tenant", "cert-a", "tenant_owner", "sites.manage", "sites.read", "certificates.manage", "dns.manage")
	f.b = f.insertActor("tenant", "cert-b", "tenant_owner", "sites.manage", "sites.read")
	f.sites = NewService(NewStoreWithClock(f.pool, f.clock, nil))
	orders := dnsacme.NewStoreWithEntitlement(f.pool, f.clock, nil)
	checks := 0
	orders.CheckHTTP01With(func(_ context.Context, _ pgx.Tx, scope uuid.UUID, domains []string) (string, []string, error) {
		checks++
		if scope != f.a.scopeID || len(domains) != 1 {
			t.Fatal("unexpected HTTP validation")
		}
		if domains[0] == "unserved.example.test" {
			return domains[0], nil, nil
		}
		return "", nil, nil
	})
	worker := f.sites.NewAutoCertificateWorker(dnsacme.NewService(orders, nil), nil)
	ctx := t.Context()
	create := func(a trustActor, name string) (Site, error) {
		key := f.key("cert")
		req := CreateRequest{IdempotencyKey: key, RequestID: key, Fields: SiteFields{Domains: []string{name}, HTTPPorts: []string{"80"}, HTTPSPorts: []string{"443"}, HTTPSEnabled: true, AutoCertificate: true, Origins: []string{"192.0.2.1"}, Enabled: true, Status: StatusActive}}
		result, err := f.sites.Create(ctx, a.siteActor(), req)
		if err == nil {
			replay, err := f.sites.Create(ctx, a.siteActor(), req)
			if err != nil || !replay.Replayed || replay.Site.ID != result.Site.ID {
				t.Fatalf("create replay: %v", err)
			}
		}
		return result.Site, err
	}
	run := func(item Site, want, code string) {
		t.Helper()
		handled, err := worker.RunOnce(ctx)
		if err != nil || !handled {
			t.Fatalf("worker claimed=%v: %v", handled, err)
		}
		status, err := f.sites.AutoCertificateStatus(ctx, item.ScopeID, item.ID)
		if err != nil || status == nil || status.State != want || status.FailureCode != code {
			t.Fatalf("%s status=%+v want=%s/%s: %v", item.Domain, status, want, code, err)
		}
		if other, err := f.sites.AutoCertificateStatus(ctx, f.b.scopeID, item.ID); err != nil || other != nil {
			t.Fatal("cross-scope result")
		}
	}
	if _, err := create(f.b, "forbidden.example.test"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("without certificate permission: %v", err)
	}
	f.insertVerifiedProvider(f.b, "unrelated-cloudflare")
	f.verifier = &trustVerifier{txt: map[string]string{}, http: map[string]string{}}
	var err error
	f.service, err = domainownership.NewService(f.pool, audit.NewWithClock(f.pool, f.clock), f.verifier, nil, f.clock)
	if err != nil {
		t.Fatal(err)
	}
	f.verify(f.a, "example.test", domainownership.MethodDNSTXT)
	wildcard, err := create(f.a, "*.wild.example.test")
	if err != nil {
		t.Fatal(err)
	}
	run(wildcard, "failed", "dns_required")
	if checks != 0 {
		t.Fatal("wildcard fell back to HTTP")
	}
	unserved, err := create(f.a, "unserved.example.test")
	if err != nil {
		t.Fatal(err)
	}
	run(unserved, "failed", "http_not_ready")
	plain, err := create(f.a, "测试.example.test")
	if err != nil {
		t.Fatal(err)
	}
	run(plain, "issuing", "")
	var order uuid.UUID
	var domain string
	if err := f.pool.QueryRow(ctx, `SELECT id,domains[1] FROM certificate_orders WHERE scope_id=$1 AND challenge_type='http-01' AND auto_renew`, f.a.scopeID).Scan(&order, &domain); err != nil || domain != "xn--0zwm56d.example.test" {
		t.Fatalf("HTTP order=%v domain=%s err=%v", order, domain, err)
	}
	f.exec(`UPDATE site_auto_certificate_tasks SET next_check_at=now() WHERE site_id=$1`, plain.ID)
	run(plain, "issuing", "")
	var count int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM certificate_orders WHERE scope_id=$1`, f.a.scopeID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("poll issued another order: %d %v", count, err)
	}
	manual, err := create(f.a, "manual.example.test")
	if err != nil {
		t.Fatal(err)
	}
	existing, err := worker.orders.CreateOrder(ctx, dnsacme.Actor{ScopeID: f.a.scopeID, UserID: f.a.userID, ScopeKind: "tenant"},
		dnsacme.CreateOrderRequest{TargetScopeID: f.a.scopeID, Domains: manual.Domains, ChallengeType: "http-01", IdempotencyKey: f.key("manual"), RequestID: f.key("manual")})
	if err != nil {
		t.Fatal(err)
	}
	run(manual, "failed", "order_in_progress")
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM certificate_orders WHERE scope_id=$1 AND id=$2 AND status='pending'`, f.a.scopeID, existing.ID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("manual order was superseded: %v", err)
	}
	changed, err := create(f.a, "changed.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.sites.Update(ctx, f.a.siteActor(), UpdateRequest{ID: changed.ID, ExpectedRevision: changed.Revision,
		IdempotencyKey: f.key("changed"), RequestID: f.key("changed"), Fields: SiteFields{Domains: changed.Domains, HTTPPorts: []string{"80"}, HTTPSPorts: []string{"443"}, HTTPSEnabled: true, Origins: []string{"192.0.2.2"}, Enabled: true, Status: StatusActive}}); err != nil {
		t.Fatal(err)
	}
	run(changed, "failed", "site_changed")
	provider := f.insertVerifiedProvider(f.a, "own-cloudflare")
	f.exec(`INSERT INTO dns_zones(id,scope_id,provider_id,name,created_by_user_id,updated_by_user_id) VALUES ($1,$2,$3,'wild.example.test',$4,$4)`, uuid.New(), f.a.scopeID, provider, f.a.userID)
	key := f.key("retry")
	retried, err := f.sites.Update(ctx, f.a.siteActor(), UpdateRequest{ID: wildcard.ID, ExpectedRevision: wildcard.Revision, IdempotencyKey: key, RequestID: key, Fields: SiteFields{Domains: wildcard.Domains, HTTPPorts: []string{"80"}, HTTPSPorts: []string{"443"}, HTTPSEnabled: true, AutoCertificate: true, Origins: []string{"192.0.2.1"}, Enabled: true, Status: StatusActive}})
	if err != nil {
		t.Fatal(err)
	}
	run(retried.Site, "issuing", "")
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM certificate_orders WHERE scope_id=$1 AND dns_provider_id=$2 AND challenge_type='dns-01' AND auto_renew`, f.a.scopeID, provider).Scan(&count); err != nil || count != 1 {
		t.Fatalf("wrong DNS order: %d %v", count, err)
	}
	revoked, err := create(f.a, "revoked.example.test")
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE auth_sessions SET revoked_at=now(),revocation_reason='logout' WHERE id=$1`, f.a.sessionID)
	run(revoked, "failed", "authorization_expired")
}

func TestSiteAutoCertificateReuseAndFailedPublication(t *testing.T) {
	f := newTrustFixture(t)
	ctx := t.Context()
	tenant := f.insertActor("tenant", "auto-tls", "tenant_owner", "sites.read", "sites.manage", "certificates.manage", "certificates.read")
	actor := tenant.siteActor()
	name := "reuse.example.test"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: f.now.Add(-time.Hour), NotAfter: f.now.Add(60 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: f.now.Add(-time.Hour), NotAfter: f.now.Add(30 * 24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	chain := []byte{}
	for _, c := range []*x509.Certificate{leaf, root} {
		pub := &leafKey.PublicKey
		if c == root {
			pub = &key.PublicKey
		}
		der, err := x509.CreateCertificate(rand.Reader, c, root, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	private, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyring, err := certificateasset.NewAESGCMPrivateKeyEnvelopeKeyring(certificateasset.PrivateKeyWrappingKey{ID: "test", Material: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	assets, err := certificateasset.NewStore(f.pool, keyring)
	if err != nil {
		t.Fatal(err)
	}
	imported, err := assets.Import(ctx, certificateasset.Actor{UserID: actor.UserID, ScopeID: actor.ScopeID, ScopeKind: "tenant", SessionID: actor.SessionID}, certificateasset.ImportRequest{
		TenantScopeID: actor.ScopeID, Name: name, Source: certificateasset.SourceUploaded, CertificatePEM: chain, PrivateKeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), RequestID: f.key("import"), IdempotencyKey: f.key("import")})
	if err != nil {
		t.Fatal(err)
	}
	created, err := f.sites.Create(ctx, actor, CreateRequest{RequestID: f.key("new"), IdempotencyKey: f.key("new"), Fields: SiteFields{Domains: []string{name}, HTTPPorts: []string{"80"}, HTTPSPorts: []string{"443"}, HTTPSEnabled: true, AutoCertificate: true, Origins: []string{"192.0.2.1"}, Enabled: true, Status: StatusActive}})
	if err != nil {
		t.Fatal(err)
	}
	worker := f.sites.NewAutoCertificateWorker(nil, assets)
	check := func(want, code string) {
		t.Helper()
		if done, err := worker.RunOnce(ctx); err != nil || !done {
			t.Fatalf("worker: %v, %v", done, err)
		}
		status, err := f.sites.AutoCertificateStatus(ctx, actor.ScopeID, created.Site.ID)
		if err != nil || status == nil || status.State != want || status.FailureCode != code {
			t.Fatalf("status=%+v, %v", status, err)
		}
		var protected bool
		if err := f.pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM site_pending_tls_719 WHERE site_id=$1 AND cardinality(base_domains)=0)`, created.Site.ID).Scan(&protected); err != nil || !protected {
			t.Fatalf("unconfirmed site published: %v", err)
		}
	}
	check("publishing", "")
	intents, err := certificateasset.NewPublicationIntentStore(f.pool, certificateasset.DefaultPublicationIntentStoreConfig())
	if err != nil {
		t.Fatal(err)
	}
	lease, ok, err := intents.ClaimPublicationIntent(ctx, "site-auto-certificate-test")
	if err != nil || !ok || lease.SiteID != created.Site.ID || lease.VersionID != imported.Version.ID {
		t.Fatalf("wrong material: claimed=%t err=%v", ok, err)
	}
	if err := intents.PermanentlyFailPublicationIntent(ctx, lease, "node_unavailable"); err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE site_auto_certificate_tasks SET next_check_at=now() WHERE site_id=$1`, created.Site.ID)
	check("failed", "delivery_failed")
	var count int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM certificate_orders WHERE scope_id=$1`, actor.ScopeID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("reused certificate created %d orders, %v", count, err)
	}
}
