package dashboardhttp

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cdnca/cdnca/services/control-api/internal/dashboard"
)

func TestAgentDisabledCountNegotiatedForAdminHome(t *testing.T) {
	auth := platformAuthenticator()
	auth.session.Principal.Permissions = []string{"platform.admin"}
	reader := &fakeReader{admin: dashboard.AdminResponse{NodeHealth: dashboard.Available(dashboard.NodeHealthStats{Total: 1, OnlineFresh: 1, Disabled: 2})}}
	h := newTestHandler(t, auth, reader, 1<<20).(*Handler)
	for _, accept := range []string{"*/*", "application/json; node-health=2", "application/json", "application/json; node-health=2"} {
		req := httptest.NewRequest(http.MethodGet, "/v1/admin/dashboard?range=seven_days&timezone=Asia%2FShanghai&view=home", nil)
		req.Header.Set("Authorization", "Bearer signed-session")
		req.Header.Set("Accept", accept)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET returned %d", rec.Code)
		}
		raw := rec.Body.Bytes()
		if !bytes.Contains(raw, []byte(`"online_fresh":1`)) || bytes.Contains(raw, []byte(`"disabled":2`)) != (accept == "application/json; node-health=2") {
			t.Errorf("unexpected node health fields for %q (%d bytes)", accept, len(raw))
		}
	}
	if reader.adminCalls != 4 || reader.admin.NodeHealth.Value.Disabled != 2 {
		t.Fatal("extra queries or cached result modified")
	}
}
