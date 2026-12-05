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
