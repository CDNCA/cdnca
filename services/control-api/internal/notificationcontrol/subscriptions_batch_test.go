package notificationcontrol

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/audit"
)

func TestSubscriptionBatchParity(t *testing.T) {
	pool := notificationControlPool(t)
	now := func() time.Time { return controlTestNow }
	store, err := NewStoreWithDependencies(pool, audit.NewWithClock(pool, now), now)
	if err != nil {
		t.Fatal(err)
	}
	tenant := seedControlActor(t, pool, "tenant")
	member := seedControlMember(t, pool, tenant.ScopeID, "tenant")
	other := seedControlActor(t, pool, "tenant")
	staff := seedControlActor(t, pool, "platform")
	off := false
	if _, err := store.UpdateSubscription(t.Context(), tenant, "ticket.replied", UpdateSubscriptionRequest{InboxEnabled: &off, RequestID: "batch-own"}); err != nil {
		t.Fatal(err)
	}
	for _, actor := range []Actor{tenant, member, other, staff} {
		for i := 0; i < len(supportedEventTypes); i += 32 {
			events := supportedEventTypes[i:min(i+32, len(supportedEventTypes))]
			items, err := store.ListSubscriptions(t.Context(), actor, events)
			if err != nil || len(items) != len(events) {
				t.Fatalf("batch len %d err %v", len(items), err)
			}
			for j, event := range events {
				one, err := store.GetSubscription(t.Context(), actor, event)
				if err != nil || !reflect.DeepEqual(one, items[j]) {
					t.Fatalf("%s differs: single %+v batch %+v err %v", event, one, items[j], err)
				}
			}
		}
	}
	for _, invalid := range [][]string{nil, {""}, {"ticket.replied", "ticket.replied"}, {"unknown"}, make([]string, 33)} {
		if _, err := store.ListSubscriptions(t.Context(), tenant, invalid); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("invalid: %v", err)
		}
	}
	if _, err := pool.Exec(t.Context(), `UPDATE auth_sessions SET revoked_at=$2,revocation_reason='batch-test' WHERE id=$1`, tenant.SessionID, controlTestNow); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ListSubscriptions(t.Context(), tenant, []string{"unknown"}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("revoked: %v", err)
	}
}
