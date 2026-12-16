package acmehttp01

import (
	"testing"

	"github.com/cdnca/cdnca/services/control-api/internal/acmeworker"
	"github.com/google/uuid"
)

func TestNodeDeliveryPublicReason(t *testing.T) {
	err := &NodeDeliveryError{Pending: []uuid.UUID{uuid.New()}, Failed: []uuid.UUID{uuid.New()}}
	if got := acmeworker.PublicReason(acmeworker.TerminalFailure(acmeworker.CodeChallengePublishFailed, err)); got != "http01|unconfirmed" {
		t.Fatalf("got %q", got)
	}
}
