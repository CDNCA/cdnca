package dnsproviderremote

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
	"github.com/google/uuid"
)

// https://docs.dnspod.cn/api/add-record/: 500025 and 500026 are explicit
// A/CNAME load-balancing refusals, unlike a missing or unreadable response.
func TestDNSPodRecordLimitRefusalDoesNotBecomeUnknownWrite(t *testing.T) {
	const limitCode = "dns_provider_remote_record_limit_exceeded"
	for _, test := range []struct {
		name, body string
		recordType dnscheck.RecordType
		value      string
		wantState  MutationClaimState
		wantCode   string
		httpStatus int
	}{
		{"A limit", `{"status":{"code":"500025","message":"private-provider-response token=fixture-secret"}}`, dnscheck.RecordA, "192.0.2.10", MutationNotApplied, limitCode, 200},
		{"CNAME limit", `{"status":{"code":"500026","message":"private-provider-response token=fixture-secret"}}`, dnscheck.RecordCNAME, "edge.example.net.", MutationNotApplied, limitCode, 200},
		{"success", `{"status":{"code":"1"},"record":{"id":"target"}}`, dnscheck.RecordA, "192.0.2.10", MutationSucceeded, "", 200},
		{"unknown business code", `{"status":{"code":"500999","message":"private-provider-response token=fixture-secret"}}`, dnscheck.RecordA, "192.0.2.10", MutationUncertain, "provider_recovery_pending", 200},
		{"malformed response", `{`, dnscheck.RecordA, "192.0.2.10", MutationUncertain, "provider_recovery_pending", 200},
		{"success missing record ID", `{"status":{"code":"1"},"record":{}}`, dnscheck.RecordA, "192.0.2.10", MutationUncertain, "provider_recovery_pending", 200},
		{"server failure with limit envelope", `{"status":{"code":"500025"}}`, dnscheck.RecordA, "192.0.2.10", MutationUncertain, "provider_recovery_pending", 502},
	} {
		t.Run(test.name, func(t *testing.T) {
			created, mutations := false, 0
			config := completeTestConfig(reconcileHTTPProviderConfig(providerDNSPodCN))
			provider, _ := newProviderTestAdapter(t, config, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/Record.List":
					if !created {
						writeTestJSON(t, w, map[string]any{"status": map[string]any{"code": "10"}})
						return
					}
					writeTestJSON(t, w, map[string]any{"status": map[string]any{"code": "1"},
						"info": map[string]any{"records_num": "1"}, "records": []map[string]any{{
							"id": "target", "name": "www", "type": test.recordType.String(), "line": "默认", "value": strings.TrimSuffix(test.value, "."), "ttl": "600",
						}}})
				case "/Record.Create":
					mutations++
					created = test.wantState == MutationSucceeded
					w.WriteHeader(test.httpStatus)
					_, _ = w.Write([]byte(test.body))
				default:
					t.Errorf("unexpected provider method %s", r.URL.Path)
					w.WriteHeader(http.StatusMethodNotAllowed)
				}
			}), time.Second)
			authority := &malformedAppliedAuthority{revision: 7, config: config}
			adapter, err := NewReconcileAdapter(authority, &providerReconcileRemote{adapter: provider})
			if err != nil {
				t.Fatal(err)
			}
			mutation := dnscheck.ProviderMutation{ClientRequestID: "dnspod-limit-test", TenantID: uuid.New(), SiteID: uuid.New(), ZoneID: uuid.New(), ExpectedRevision: 7,
				Operation: dnscheck.ProviderOperation{Action: dnscheck.ProviderCreate, Name: "www.example.test.", Type: test.recordType, Value: test.value, TTL: 600}}
			result, err := adapter.Mutate(t.Context(), mutation)
			if mutations != 1 || authority.state != test.wantState {
				t.Fatalf("mutations=%d state=%s error=%v, want one write and %s", mutations, authority.state, err, test.wantState)
			}
			if test.wantCode == "" {
				if err != nil || result.RecordID != "target" || result.Revision != 8 {
					t.Fatalf("success=(%+v,%v), want confirmed target at revision 8", result, err)
				}
				return
			}
			var providerErr *dnscheck.ProviderError
			if !errors.As(err, &providerErr) || providerErr.Code != test.wantCode || providerErr.ProviderRequestID != ProviderMutationRequestID(mutation.ClientRequestID) {
				t.Fatalf("error=%v, want stable %s with the original request identity", err, test.wantCode)
			}
			wantClass := dnscheck.ProviderErrorTransient
			if test.wantState == MutationNotApplied {
				wantClass = dnscheck.ProviderErrorPermanent
			}
			if providerErr.Class != wantClass || authority.revision != 7 {
				t.Fatalf("class=%s revision=%d, want %s and unchanged revision", providerErr.Class, authority.revision, wantClass)
			}
			for _, sensitive := range []string{"fixture-secret", "private-provider-response", "login_token"} {
				if strings.Contains(fmt.Sprintf("%+v", err), sensitive) {
					t.Fatalf("error leaked provider response field %q", sensitive)
				}
			}
		})
	}
}

func TestDNSPodRecordLimitCodeOnlyClassifiesWriteRefusals(t *testing.T) {
	for _, action := range []dnscheck.ProviderAction{dnscheck.ProviderCreate, dnscheck.ProviderUpdate} {
		for _, code := range []string{"500025", "500026"} {
			t.Run(string(action)+"/"+code, func(t *testing.T) {
				config := completeTestConfig(reconcileHTTPProviderConfig(providerDNSPodCN))
				provider, _ := newProviderTestAdapter(t, config, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					writeTestJSON(t, w, map[string]any{"status": map[string]any{"code": code}})
				}), time.Second)
				operation := dnscheck.ProviderOperation{Action: action, Name: "www.example.test.", Type: dnscheck.RecordA, Value: "192.0.2.10", TTL: 600}
				if action == dnscheck.ProviderUpdate {
					operation.RecordID, operation.PreviousValue, operation.PreviousTTL = "target", "192.0.2.9", 600
				}
				_, err := (&providerReconcileRemote{adapter: provider}).Mutate(t.Context(), config, operation)
				if ErrorCodeOf(err) != "dns_provider_remote_record_limit_exceeded" {
					t.Fatalf("error=%v, want explicit record limit", err)
				}
				_, err = (&dnsPodProvider{adapter: provider}).request(t.Context(), config, "/Domain.Info", nil)
				if ErrorCodeOf(err) != CodeInvalidResponse {
					t.Fatalf("read method error=%v, want unknown response kept unchanged", err)
				}
			})
		}
	}
}
