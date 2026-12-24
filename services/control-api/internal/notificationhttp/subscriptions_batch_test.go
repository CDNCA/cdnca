package notificationhttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/cdnca/cdnca/services/control-api/internal/identity"
	"github.com/cdnca/cdnca/services/control-api/internal/notificationcontrol"
	"github.com/google/uuid"
)

type subscriptionBatchStub struct {
	stubService
	actor notificationcontrol.Actor
}

func (s *subscriptionBatchStub) ListSubscriptions(_ context.Context, actor notificationcontrol.Actor, events []string) ([]notificationcontrol.Subscription, error) {
	if s.actor != actor {
		return nil, notificationcontrol.ErrPermissionDenied
	}
	if !slices.Equal(events, []string{"ticket.created", "ticket.replied"}) {
		return nil, notificationcontrol.ErrInvalidInput
	}
	return []notificationcontrol.Subscription{{EventType: events[0]}, {EventType: events[1]}}, nil
}
func TestSubscriptionBatchHTTP(t *testing.T) {
	session := identity.AuthenticatedSession{SessionID: uuid.New(), Principal: identity.Principal{UserID: uuid.New(), ScopeID: uuid.New(), ScopeKind: "tenant"}}
	svc := &subscriptionBatchStub{actor: notificationcontrol.Actor{UserID: session.Principal.UserID, ScopeID: session.Principal.ScopeID, ScopeKind: "tenant", SessionID: session.SessionID}}
	h, err := New(svc, func(*http.Request) (identity.AuthenticatedSession, error) { return session, nil })
	if err != nil {
		t.Fatal(err)
	}
	const path = "/v1/account/notification-subscriptions?event_type=ticket.created&event_type=ticket.replied"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	if w.Code != 200 || w.Header().Get("ETag") != "" {
		t.Fatal(w.Code)
	}
	for _, suffix := range []string{"&scope_id=fake", "&event_type=bogus", "&%zz", "&event_type=ticket.created"} {
		assertStatusCode(t, h, "GET", path+suffix, "", "", 400, "validation_error")
	}
	assertStatusCode(t, h, "PUT", path, "", "", 405, "method_not_allowed")
	session.Principal.UserID = uuid.New()
	assertStatusCode(t, h, "GET", path, "", "", 403, "notification_permission_denied")
	session.SessionID = uuid.Nil
	assertStatusCode(t, h, "GET", path, "", "", 401, "authentication_required")
}
