//go:build integration

package httpapi

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/identity"
	"github.com/cdnca/cdnca/services/control-api/internal/site"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestSiteCNAMEHTTPSelectionAndPermissions(t *testing.T) {
	pool := isolatedTestPool(t)
	passwordHash, err := identity.HashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	a := insertSiteTenant(t, pool, "CNAME A", "cname-a", "CNAME A", passwordHash)
	b := insertSiteTenant(t, pool, "CNAME B", "cname-b", "CNAME B", passwordHash)
	if _, err := pool.Exec(t.Context(), `WITH additions AS (
		INSERT INTO role_permissions(role_id,permission_name) SELECT id,'dns.manage' FROM roles
		WHERE scope_id=$1 AND name='tenant_owner' ON CONFLICT DO NOTHING RETURNING role_id,permission_name)
		INSERT INTO custom_rbac_system_role_permission_additions(role_id,permission_name) SELECT role_id,permission_name FROM additions`, a.scopeID); err != nil {
		t.Fatal(err)
	}
	tokens, err := identity.NewTokenManager("site-cname-change-http-secret-at-least-32-bytes", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	identityService, err := identity.NewService(identity.NewStore(pool), tokens, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(New(pool, identityService, Config{APIKeyPepper: bytes.Repeat([]byte{0x53}, 32), CookieSecure: false}).Handler())
	t.Cleanup(server.Close)
	client := server.Client()
	authA := loginForScope(t, client, server.URL, a.username, a.scopeID)
	authB := loginForScope(t, client, server.URL, b.username, b.scopeID)
	idA := insertQuickBlockSite(t, pool, a.scopeID, a.userID)
	idB := insertQuickBlockSite(t, pool, b.scopeID, b.userID)
	providerID := uuid.New()
	if _, err := pool.Exec(t.Context(), `INSERT INTO dns_providers(id,scope_id,name,provider_type,credential_key_id,credential_ciphertext,created_by_user_id,updated_by_user_id)
		VALUES($1,$2,'CNAME fixture','dnspod_cn','fixture',$3,$4,$4)`, providerID, a.scopeID, make([]byte, 32), a.userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), `INSERT INTO dns_zones(id,scope_id,provider_id,name,is_default,created_by_user_id,updated_by_user_id)
		VALUES($1,$2,$3,'cdn.example.com',true,$4,$4)`, uuid.New(), a.scopeID, providerID, a.userID); err != nil {
		t.Fatal(err)
	}
	path := server.URL + "/v1/sites/" + idA.String()
	var options site.CNAMEOptions
	decodeResponse(t, siteRequest(t, client, http.MethodGet, path+"/cname-options", nil, authA.AccessToken, "", ""), http.StatusOK, &options)
	if len(options.Domains) != 1 || options.Domains[0] != "cdn.example.com" || !options.AllowCustomLabel {
		t.Fatalf("options=%+v", options)
	}
	request := map[string]any{"expected_version": 1, "mode": "specified", "domain": "cdn.example.com", "label": "selected"}
	assertErrorBody(t, siteRequest(t, client, http.MethodGet, path+"/cname-options", nil, authB.AccessToken, "", ""), http.StatusNotFound, "site_not_found")
	assertErrorBody(t, siteRequest(t, client, http.MethodPut, server.URL+"/v1/sites/"+idB.String()+"/cname", request, authB.AccessToken, "cname-no-dns", ""), http.StatusForbidden, "permission_denied")
	// A real provider claim pins this site's authority. A refused change must
	// return a known conflict and leave the original request safe to retry.
	jobID, claimID := uuid.New(), uuid.New()
	claimNow := time.Now().UTC().Truncate(time.Microsecond)
	var tenantID, zoneID uuid.UUID
	if err := pool.QueryRow(t.Context(), `SELECT tenant_id FROM access_scopes WHERE id=$1`, a.scopeID).Scan(&tenantID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(t.Context(), `SELECT id FROM dns_zones WHERE scope_id=$1 AND provider_id=$2`, a.scopeID, providerID).Scan(&zoneID); err != nil {
		t.Fatal(err)
	}
	statements := []struct {
		query string
		args  []any
	}{
		{`INSERT INTO background_jobs(id,tenant_id,kind,subject,idempotency_key,request_digest,request_id,trace_id,
			state,attempt,max_attempts,claimable_at,total_count,created_at,updated_at)
			VALUES($1,$2,'dns_reconcile','dns_reconcile/site','cname-busy-job',$3,'cname-busy-request','',
			'queued',0,1,$4,1,$4,$4)`, []any{jobID, tenantID, make([]byte, 32), claimNow}},
		{`INSERT INTO background_job_items(tenant_id,job_id,ordinal,item_id,state)
			VALUES($1,$2,1,'reconcile','pending')`, []any{tenantID, jobID}},
		{`INSERT INTO dns_reconcile_tasks(tenant_id,tenant_scope_id,job_id,site_id,zone_id,idempotency_key,
			job_idempotency_key,payload_digest,job_request_digest,canonical_request,plan_digest,deterministic_plan,
			initial_provider_revision,required_consecutive,created_at)
			VALUES($1,$2,$3,$4,$5,'cname-busy-raw','cname-busy-job',$6,$6,'{}'::jsonb,$6,'{}'::jsonb,1,3,$7)`,
			[]any{tenantID, a.scopeID, jobID, idA, zoneID, make([]byte, 32), claimNow}},
		{`INSERT INTO dns_reconcile_operations(tenant_id,job_id,phase,ordinal,source_sequence,action,client_request_id,operation,created_at)
			VALUES($1,$2,'apply',1,1,'create','cname-busy-operation',
			'{"Sequence":1,"Action":"create","Name":"www.cdn.example.com.","Type":"A","Value":"192.0.2.10","TTL":300,"Reason":"missing_record"}',clock_timestamp())`, []any{tenantID, jobID}},
		{`INSERT INTO dns_reconcile_provider_mutation_claims(
			tenant_id,client_request_id,job_id,phase,operation_ordinal,site_id,zone_id,provider_id,claim_id,lease_expires_at,state,
			expected_site_revision,expected_zone_revision,expected_provider_revision,site_config_digest,operation_digest,authority_digest,
			provider_config_digest,credential_digest,provider_request_id,claimed_at)
			SELECT $1,operation.client_request_id,$2,'apply',1,site.id,zone.id,provider.id,$3,
			statement_timestamp()+interval '2 minutes','claimed',site.revision,zone.revision,provider.revision,
			dns_reconcile_site_config_digest_089(site),dns_reconcile_operation_digest_089(operation.operation),
			dns_reconcile_authority_digest_089(site.scope_id,site,zone,provider),dns_reconcile_provider_config_digest_089(zone,provider),
			dns_reconcile_credential_digest_089(provider.credential_key_id,provider.credential_ciphertext),'cname-busy-provider-request',statement_timestamp()
			FROM sites site JOIN dns_zones zone ON zone.scope_id=site.scope_id AND zone.id=$5
			JOIN dns_providers provider ON provider.id=zone.provider_id AND provider.scope_id=zone.scope_id
			JOIN dns_reconcile_operations operation ON operation.tenant_id=$1 AND operation.job_id=$2
			WHERE site.id=$4`, []any{tenantID, jobID, claimID, idA, zoneID}},
	}
	if err := pgx.BeginFunc(t.Context(), pool, func(tx pgx.Tx) error {
		for _, statement := range statements {
			if _, err := tx.Exec(t.Context(), statement.query, statement.args...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	assertErrorBody(t, siteRequest(t, client, http.MethodPut, path+"/cname", request, authA.AccessToken, "cname-http-change", ""), http.StatusConflict, "site_dns_mutation_in_progress")
	if _, err := pool.Exec(t.Context(), `UPDATE dns_reconcile_provider_mutation_claims
		SET state='conflict',final_zone_revision=expected_zone_revision,finalized_at=clock_timestamp()
		WHERE tenant_id=$1 AND client_request_id='cname-busy-operation' AND claim_id=$2`, tenantID, claimID); err != nil {
		t.Fatal(err)
	}
	var updated siteDetailResponse
	decodeResponse(t, siteRequest(t, client, http.MethodPut, path+"/cname", request, authA.AccessToken, "cname-http-change", ""), http.StatusOK, &updated)
	if updated.ID != idA || updated.Version != 2 || updated.Basic.CNAMEState == nil || *updated.Basic.CNAMEState != "pending" || updated.Basic.CNAMETaskID == nil {
		t.Fatalf("updated=%+v", updated)
	}
	var replay siteDetailResponse
	decodeResponse(t, siteRequest(t, client, http.MethodPut, path+"/cname", request, authA.AccessToken, "cname-http-change", ""), http.StatusOK, &replay)
	if replay.Version != updated.Version || *replay.Basic.CNAMETaskID != *updated.Basic.CNAMETaskID {
		t.Fatalf("replay=%+v", replay)
	}
	assertErrorBody(t, siteRequest(t, client, http.MethodPut, path+"/cname", request, authA.AccessToken, "cname-stale", ""), http.StatusConflict, "version_conflict")
	request["expected_version"] = 2
	request["domain"] = "unconfigured.example.com"
	assertErrorBody(t, siteRequest(t, client, http.MethodPut, path+"/cname", request, authA.AccessToken, "cname-unavailable", ""), http.StatusConflict, "cname_domain_unavailable")
	request["domain"] = "cdn.example.com"
	request["label"] = "www"
	assertErrorBody(t, siteRequest(t, client, http.MethodPut, path+"/cname", request, authA.AccessToken, "cname-reserved", ""), http.StatusBadRequest, "cname_label_reserved")
	request["label"] = "selected"
	request["unknown"] = true
	assertErrorBody(t, siteRequest(t, client, http.MethodPut, path+"/cname", request, authA.AccessToken, "cname-unknown", ""), http.StatusBadRequest, "invalid_request")
}
