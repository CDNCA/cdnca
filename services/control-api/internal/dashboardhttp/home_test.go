package dashboardhttp

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
)

func TestAdminHomeViewIsExplicitAndPlatformOnly(t *testing.T) {
	const admin = "/v1/admin/dashboard?range=previous_month&timezone=Asia%2FShanghai"
	site, node := uuid.NewString(), uuid.NewString()
	for _, tc := range []struct {
		path string
		auth *fakeAuthenticator
		want int
	}{
		{admin + "&view=home&site_id=" + site + "&node_id=" + node, platformAuthenticator(), 200},
		{admin, platformAuthenticator(), 200},
		{admin + "&view=", platformAuthenticator(), 400},
		{admin + "&view=unknown", platformAuthenticator(), 400},
		{admin + "&view=home&view=home", platformAuthenticator(), 400},
		{admin + "&view=home&tenant_id=" + site, platformAuthenticator(), 403},
		{admin + "&view=home", tenantAuthenticator(), 403},
		{"/v1/dashboard?range=today&timezone=UTC&view=home", tenantAuthenticator(), 400},
	} {
		t.Run(tc.path, func(t *testing.T) {
			reader := new(fakeReader)
			handler := newTestHandler(t, tc.auth, reader, 1<<20)
			request := httptest.NewRequest(http.MethodGet, tc.path, nil)
			request.Header.Set("Authorization", "Bearer signed-session")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != tc.want {
				t.Fatalf("status = %d, want %d", response.Code, tc.want)
			}
			if tc.want != 200 {
				if reader.adminCalls+reader.tenantCalls != 0 {
					t.Fatal("invalid request reached the reader")
				}
				return
			}
			q := reader.query
			if reader.adminCalls != 1 || q.Home != (tc.path != admin) || q.Range != "previous_month" || q.Timezone != "Asia/Shanghai" ||
				!q.AsOf.Equal(handlerTestNow) || q.SiteID != request.URL.Query().Get("site_id") || q.NodeID != request.URL.Query().Get("node_id") {
				t.Fatalf("wrong dashboard request: %#v", q)
			}
		})
	}
}
