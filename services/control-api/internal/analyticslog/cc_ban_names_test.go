package analyticslog

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

func TestCCBanNamesUseSiteAndPolicyRatherThanRequestHost(t *testing.T) {
	now := time.Date(2026, 11, 29, 8, 0, 0, 0, time.UTC)
	ruleID := "018f0000-0000-7000-8000-0000000000a1"
	for _, audience := range []string{"tenant", "platform"} {
		t.Run(audience, func(t *testing.T) {
			actor := Actor{ScopeKind: audience, TenantID: tenantA, Permissions: []string{ReadPermission}}
			path := "/v1/analytics/logs/cc-bans"
			wantTenant := tenantA
			if audience == "platform" {
				actor.TenantID, wantTenant = "", ""
				actor.Permissions = []string{"platform.admin"}
				path = "/v1/admin/analytics/logs/cc-bans"
			}
			store := &ccBanTestStore{recordingStore: &recordingStore{}, page: CCBanPage{Items: []CCBan{{
				SiteID: siteA, Host: "192.0.2.40", ClientIP: "192.0.2.9", RuleID: ruleID, BanCount: 2,
				FirstBannedAt: now.Add(-time.Hour), LastBannedAt: now.Add(-time.Minute),
			}}, SnapshotAt: now}}
			handler := newTestHandler(t, store, actor, HandlerConfig{})
			var tenant string
			var refs []EventNameRef
			handler.SetEventNameLookup(fixedEventNames{tenant: &tenant, refs: &refs, names: EventNames{
				Sites: map[string]string{siteA: "www.example.test"},
				Rules: map[string]map[string]string{"policy": {ruleID: "登录限频"}},
			}})
			response := doGET(handler, path, queryValues(now.Add(-24*time.Hour), now))
			var decoded struct {
				Data []struct {
					Host       string `json:"host"`
					SiteDomain string `json:"site_domain"`
					RuleName   string `json:"rule_name"`
				} `json:"data"`
			}
			if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &decoded) != nil || len(decoded.Data) != 1 {
				t.Fatalf("response = %d %s", response.Code, response.Body.String())
			}
			row := decoded.Data[0]
			if row.Host != "192.0.2.40" || row.SiteDomain != "www.example.test" || row.RuleName != "登录限频" {
				t.Fatalf("names = %+v", row)
			}
			if tenant != wantTenant || len(refs) != 1 || refs[0] != (EventNameRef{SiteID: siteA, RuleID: ruleID}) {
				t.Fatalf("lookup scope = %q, refs = %+v", tenant, refs)
			}
		})
	}
}
