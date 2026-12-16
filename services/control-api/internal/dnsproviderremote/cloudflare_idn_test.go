package dnsproviderremote

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestCloudflareIDNZoneIdentity(t *testing.T) {
	const apex = "xn--fsqu00a.xn--0zwm56d"
	config := ProviderConfig{ProviderType: providerCloudflare, ZoneName: apex,
		Credentials: map[string]string{"api_token": "cloudflare-token-123"}}
	adapter, _ := newProviderTestAdapter(t, config, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/zones" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		query := r.URL.Query()
		rows := []any{map[string]string{"id": "z1", "name": "例子.测试."}}
		perPage := 2
		if query.Get("name") == "" {
			perPage = 50
			rows = append(rows, map[string]string{"id": "z2", "name": "CDN.例子.测试"})
		} else if query.Get("name") != apex {
			t.Errorf("unexpected zone filter: %s", query.Get("name"))
		}
		writeTestJSON(t, w, map[string]any{"success": true, "result": rows, "result_info": map[string]int{
			"page": 1, "per_page": perPage, "count": len(rows), "total_count": len(rows), "total_pages": 1}})
	}), time.Second)
	ctx := context.Background()
	remote := &providerReconcileRemote{adapter: adapter}
	for _, name := range []string{"www.cdn." + apex, "WWW.cdn.例子.测试."} {
		if got, err := remote.ResolveZoneApex(ctx, providerCloudflare, config.Credentials, name); err != nil || got != "cdn."+apex {
			t.Errorf("ResolveZoneApex(%q) = %q, %v", name, got, err)
		}
	}
	_, err := remote.ResolveZoneApex(ctx, providerCloudflare, config.Credentials, "lookalike"+apex)
	assertRemoteError(t, err, CodeZoneNotHosted)
	if domains, err := (hubRemote{remote: remote}).HostedDomains(ctx, providerCloudflare, config.Credentials); err != nil ||
		len(domains) != 2 || domains[0] != apex || domains[1] != "cdn."+apex {
		t.Errorf("HostedDomains = %v, %v", domains, err)
	}
	if id, err := (&cloudflareProvider{adapter: adapter}).zoneID(ctx, config); err != nil || id != "z1" {
		t.Errorf("zoneID = %q, %v", id, err)
	}
}
