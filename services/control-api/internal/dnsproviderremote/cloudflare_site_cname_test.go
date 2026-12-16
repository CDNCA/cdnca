package dnsproviderremote

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
)

func TestCloudflareSiteCNAMEIdentityAndDNSOnly(t *testing.T) {
	const zone = "xn--fsqu00a.xn--0zwm56d"
	const owner = "www." + zone + "."
	const target = "cdn." + zone + "."
	config := completeTestConfig(reconcileHTTPProviderConfig(providerCloudflare))
	config.ZoneName, config.ProviderZoneName = zone, zone
	adapter, _ := newProviderTestAdapter(t, config, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/zones":
			writeTestJSON(t, w, map[string]any{"success": true, "result": []any{map[string]string{"id": "z1", "name": "例子.测试"}}})
		case r.Method == http.MethodGet:
			if r.URL.Query().Get("name") != "www."+zone {
				t.Error("owner was not sent as punycode")
			}
			writeTestJSON(t, w, map[string]any{"success": true, "result_info": map[string]int{"total_count": 1}, "result": []any{map[string]any{"id": "r1", "name": "WWW.例子.测试.", "type": "CNAME", "content": "CDN.例子.测试", "proxied": false, "ttl": 300}}})
		default:
			var fields map[string]any
			if err := json.NewDecoder(r.Body).Decode(&fields); err != nil {
				t.Error(err)
			}
			if fields["proxied"] != false || fields["type"] != "CNAME" || fields["content"] != "cdn."+zone {
				t.Errorf("business CNAME payload = %v", fields)
			}
			writeTestJSON(t, w, map[string]any{"success": true, "result": map[string]string{"id": "r1"}})
		}
	}), time.Second)
	remote := &providerReconcileRemote{adapter: adapter}
	for _, action := range []dnscheck.ProviderAction{dnscheck.ProviderCreate, dnscheck.ProviderUpdate} {
		op := dnscheck.ProviderOperation{Sequence: 1, Action: action, Name: owner, Type: dnscheck.RecordCNAME, Value: target, TTL: 300, Reason: "site_auto_dns_cname"}
		if action == dnscheck.ProviderUpdate {
			op.RecordID = "r1"
			op.PreviousValue = target
			op.PreviousTTL = 300
		}
		if _, err := remote.Mutate(t.Context(), config, op); err != nil {
			t.Error(err)
		}
	}
	records, err := remote.ListZoneRecords(t.Context(), config, owner)
	if err != nil || len(records) != 1 || records[0].Name != owner || records[0].Value != target || records[0].Proxied == nil || *records[0].Proxied {
		t.Fatalf("readback = %+v, %v", records, err)
	}
}
