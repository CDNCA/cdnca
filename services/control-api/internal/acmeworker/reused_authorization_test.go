package acmeworker

import (
	"context"
	"slices"
	"testing"
)

// When the CA reuses already-valid authorizations (all domains were
// validated recently), new-order returns an order that is already "ready".
// The worker must still walk the operation phase machine through
// "authorizing" before "authorization_ready": the database trigger
// (migration 047) rejects authorization_ready from any phase other than
// authorizing with "invalid ACME authorization-ready transition", which
// previously made such orders retry forever with
// acme_operation_store_failed.
func TestIssueReusedValidAuthorizationsWalksPhaseMachine(t *testing.T) {
	protocol := newProtocolServer(t, testNow, protocolOptions{reusedValidAuthorizations: true})
	records := &challengeRecords{}
	certificates := &memoryCertificates{items: make(map[string]IssuedCertificate)}
	worker := newTestWorker(t, protocol, records, records, certificates, nil)
	operations := worker.deps.Operations.(*memoryOperations)
	var events []string
	operations.beforeAdvance = func(eventType string) { events = append(events, eventType) }

	result, err := worker.Issue(context.Background(),
		validIssueRequest(ChallengeHTTP01, "a.example.test", "b.example.test", "c.example.test"))
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	if len(result.Certificate.ChainDER) == 0 {
		t.Fatalf("no certificate issued: %+v", result)
	}
	if len(records.published) != 0 {
		t.Fatalf("challenges published for already-valid authorizations: %v", records.published)
	}
	authorizing := slices.Index(events, "authorizing")
	ready := slices.Index(events, "authorization_ready")
	if authorizing < 0 || ready < 0 || authorizing > ready {
		t.Fatalf("phase events = %v, want authorizing before authorization_ready", events)
	}
}
