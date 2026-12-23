package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/cdnca/cdnca/services/control-api/internal/dnsacme"
	"github.com/cdnca/cdnca/services/control-api/internal/identity"
	"github.com/cdnca/cdnca/services/control-api/internal/site"
)

func TestSiteAutoCertificateRejectsUnavailableWorkerAndCrossScope(t *testing.T) {
	s := &Server{}
	r := httptest.NewRequest("POST", "/v1/sites", nil)
	tenant := identity.Principal{ScopeKind: "tenant", Permissions: []string{"sites.manage"}}
	if _, err := s.siteCertificateActor(r, tenant, true); !errors.Is(err, identity.ErrPermissionDenied) {
		t.Fatalf("without certificate permission: %v", err)
	}
	tenant.Permissions = append(tenant.Permissions, "certificates.manage")
	if _, err := s.siteCertificateActor(r, tenant, true); !errors.Is(err, dnsacme.ErrCredentialUnavailable) {
		t.Fatalf("unconfigured worker: %v", err)
	}
	if _, err := s.siteCertificateActor(r, tenant, false); err != nil {
		t.Fatalf("manual path: %v", err)
	}
	tenant.ScopeKind = "platform"
	if _, err := s.siteCertificateActor(r, tenant, true); !errors.Is(err, site.ErrPermissionDenied) {
		t.Fatalf("platform auto certificate: %v", err)
	}
}

func TestSiteAutoCertificateIsExplicitWriteOnlyIntent(t *testing.T) {
	const basic = `{"domains":["new.example.net"],"http_enabled":true,"ipv6_enabled":false,"https_enabled":true,"https_listen_ports":["443"]`
	for _, tc := range []struct {
		extra string
		want  bool
	}{
		{`, "auto_certificate":true}`, true},
		{`, "auto_certificate":false}`, false},
		{`}`, false},
	} {
		var input siteBasicPayload
		if err := json.Unmarshal([]byte(basic+tc.extra), &input); err != nil {
			t.Fatal(err)
		}
		fields, err := fieldsFromBasic(input)
		if err != nil {
			t.Fatal(err)
		}
		// False/omitted must keep the digest of older idempotent requests.
		raw, err := json.Marshal(fields)
		if err != nil || bytes.Contains(raw, []byte(`"auto_certificate":true`)) != tc.want || bytes.Contains(raw, []byte(`"auto_certificate":false`)) {
			t.Fatalf("intent lost or changed old digest: want=%t err=%v", tc.want, err)
		}
	}
	var bad siteBasicPayload
	if json.Unmarshal([]byte(basic+`, "auto_certificate":"yes"}`), &bad) == nil {
		t.Fatal("accepted non-boolean certificate instruction")
	}
}
