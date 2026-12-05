package site

import (
	"github.com/cdnca/cdnca/services/control-api/internal/packageperiod"
	"github.com/cdnca/cdnca/services/control-api/internal/packagesubscription"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"testing"
	"time"
)

// openSharedPackage opens a subscription of a shared-CNAME product whose
// spec.cname.hostname is legacyHostname, on the package line group.
func (f *cnameLabelFixture) openSharedPackage(t *testing.T, legacyHostname, key string) (uuid.UUID, uuid.UUID) {
	t.Helper()
	productID := addonSiteInsertPackageProductVersionCNAMEMode(t, f.pool, f.manager, 1, 100, 1000, "shared", "cdn.cdnca.com", legacyHostname)
	if err := pgx.BeginFunc(t.Context(), f.pool, func(tx pgx.Tx) error {
		for _, table := range []string{"package_products", "package_product_versions"} {
			column := "id"
			if table == "package_product_versions" {
				column = "product_id"
			}
			if _, err := tx.Exec(t.Context(), `ALTER TABLE `+table+` DISABLE TRIGGER USER`); err != nil {
				return err
			}
			if _, err := tx.Exec(t.Context(), `UPDATE `+table+` SET spec=jsonb_set(jsonb_set(spec,'{node_group_id}',to_jsonb($2::text)),'{name}',to_jsonb($3::text)) WHERE `+column+`=$1`,
				productID, f.packageGroup.String(), "Business "+key); err != nil {
				return err
			}
			if table == "package_products" {
				if _, err := tx.Exec(t.Context(), `UPDATE package_products SET name=$2 WHERE id=$1`, productID, "Business "+key); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(t.Context(), `ALTER TABLE `+table+` ENABLE TRIGGER USER`); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	subscriptions := packagesubscription.NewService(packagesubscription.NewStoreWithClock(f.pool, func() time.Time { return f.now }))
	factor, _ := packageperiod.NewTrafficFactor(1, 1)
	month := packageperiod.DurationMonth
	opened, err := subscriptions.Open(t.Context(), f.manager, packagesubscription.OpenRequest{
		TenantScopeID: f.tenant.scopeID, OwnerUserID: f.tenant.userID, ProductID: productID, ProductRevision: 1,
		SiteLimit: 100, NodeLimit: 1, Terms: packageperiod.Terms{Duration: &month}, TimeZone: "Asia/Shanghai",
		CyclePolicy: packageperiod.CyclePolicy{Kind: packageperiod.CycleMonthly}, TrafficFactor: factor,
		IdempotencyKey: key, RequestID: key,
	})
	if err != nil {
		t.Fatal(err)
	}
	return productID, opened.Subscription.ID
}

func (f *cnameLabelFixture) createPackageSite(t *testing.T, domain string, productID, subscriptionID uuid.UUID) Site {
	t.Helper()
	created, err := f.service.Create(t.Context(), f.owner, CreateRequest{TargetScopeID: f.tenant.scopeID, OwnerUserID: f.tenant.userID,
		Fields: SiteFields{Domains: []string{domain}, HTTPPorts: []string{"80"}, Origins: []string{"192.0.2.1"},
			Enabled: false, Status: StatusDisabled, PackageID: &productID, PackageName: "Business",
			PackageSubscriptionID: &subscriptionID},
		IdempotencyKey: "cname-label-pkg-" + domain, RequestID: "cname-label-pkg-" + domain})
	if err != nil || created.Site.CNAMETaskID == nil {
		t.Fatalf("create package site %s: %v", domain, err)
	}
	return created.Site
}
