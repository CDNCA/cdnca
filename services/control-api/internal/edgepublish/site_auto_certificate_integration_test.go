//go:build integration

package edgepublish

import (
	"bytes"
	"testing"
	"time"

	agentv1 "github.com/cdnca/cdnca/proto/gen/go/agent/v1"
	"github.com/cdnca/cdnca/services/control-api/internal/edgepublish/capabilitytest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestAutoCertificatePendingDeliveryKeepsOldSiteAndOtherPublications(t *testing.T) {
	fixture := newPublishFixture(t)
	ctx := t.Context()
	old := fixture.createSiteWithPortSets(t, "old.example.test", []string{"80"}, []string{"443"}, true).Site
	oldVersion := seedSiteRuntimeV2CertificateBinding(t, fixture, old)
	other := fixture.createSite(t, "other.example.test", 80, false).Site
	holder := fixture.createSite(t, "holder.example.test", 80, false).Site
	candidate := seedSiteRuntimeV2CertificateBindingWithOptions(t, fixture, holder, siteRuntimeV2CertificateSeedOptions{sans: []string{holder.Domain, old.Domain, "new.example.test"}})
	first := fixture.createSiteWithPortSets(t, "first.example.test", []string{"80"}, []string{"443"}, true).Site
	if err := pgx.BeginFunc(ctx, fixture.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO site_domain_facts(scope_id,site_id,site_revision,action,canonical_domain,actor_scope_id,actor_user_id,request_id,occurred_at)
   VALUES($1,$2,1,'activate','old.example.test',$1,$3,'auto-tls',$4),($1,$2,1,'activate','new.example.test',$1,$3,'auto-tls',$4)`, fixture.scopeID, old.ID, fixture.userID, publishTestClock); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO site_auto_certificate_tasks(scope_id,site_id,generation,site_revision,actor_user_id,actor_revision,tenant_revision,domains,base_domains,base_https,base_binding_revision,expected_binding_revision,state,failure_code)
   VALUES($1,$2,$3,1,$4,1,1,ARRAY['old.example.test','new.example.test'],ARRAY['old.example.test','removed.example.test'],true,1,1,'failed','delivery_failed'),
    ($1,$5,$6,1,$4,1,1,ARRAY['first.example.test'],ARRAY[]::text[],false,0,0,'queued',NULL)`, fixture.scopeID, old.ID, uuid.New(), fixture.userID, first.ID, uuid.New()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO certificate_site_binding_facts(tenant_scope_id,site_id,sequence,action,asset_id,version_id,is_default,expected_revision,resulting_revision,request_id,actor_scope_id,changed_by_user_id,changed_at)
    VALUES($1,$2,2,'bind',$3,$4,true,1,2,'auto-tls-bind',$1,$5,$6)`, fixture.scopeID, old.ID, candidate.assetID, candidate.versionID, fixture.userID, publishTestClock); err != nil {
			return err
		}
		insertSiteRuntimeV2PublicationIntent(t, tx, fixture.scopeID, old.ID, 2)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	capabilitytest.SeedNodePublicationIdentityForTest(t, fixture.pool, fixture.scopeID, fixture.userID, fixture.nodeID, &agentv1.AgentCapabilities{AgentVersion: "1.0.35", BuildId: "auto-cert", OperatingSystem: "linux", Architecture: "amd64", Features: siteRuntimeV2NodeFeatures()}, publishTestClock.Add(-10*time.Minute), true)
	result, err := fixture.service.Publish(ctx, siteRuntimeV2PublishRequest(fixture, "auto-cert-protected", fixture.nodeID, siteRuntimeV2Schema))
	if err != nil {
		t.Fatal(err)
	}
	var snapshot []byte
	if err := fixture.pool.QueryRow(ctx, `SELECT canonical_snapshot FROM config_versions WHERE id=$1`, result.ConfigVersionID).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{old.Domain, other.Domain, oldVersion.String()} {
		if !bytes.Contains(snapshot, []byte(name)) {
			t.Errorf("lost active route or version %s", name)
		}
	}
	for _, name := range []string{first.Domain, "new.example.test", "removed.example.test", candidate.versionID.String()} {
		if bytes.Contains(snapshot, []byte(name)) {
			t.Errorf("published pending or removed material %s", name)
		}
	}
}
