package acmeworker

import (
	"errors"
	"testing"
)

type fakePublishDetail struct {
	kind string
}

func (e *fakePublishDetail) Error() string { return "provider refused" }
func (e *fakePublishDetail) ChallengeFailureDetail() (string, string, string) {
	return e.kind, "example.test", "_acme-challenge.failure.example.test"
}

// #9: a read-only DNS token fails PresentTXT with credentials rejected and
// the follow-up cleanup fails the same way. The order must settle failed
// with the original publish code, not retry as cleanup failure.
func TestIssueCredentialsPublishFailureIsTerminalDespiteCleanupFailure(t *testing.T) {
	protocol := newProtocolServer(t, testNow, protocolOptions{})
	records := &challengeRecords{
		presentError: &fakePublishDetail{kind: "credentials"},
		deleteError:  errors.New("delete denied"),
	}
	operations := newMemoryOperations()
	worker := newTestWorker(t, protocol, nil, records,
		&memoryCertificates{items: make(map[string]IssuedCertificate)}, nil)
	worker.deps.Operations = operations
	request := validIssueRequest(ChallengeDNS01, "failure.example.test")

	result, err := worker.Issue(t.Context(), request)
	if ErrorCodeOf(err) != CodeChallengePublishFailed || !IsTerminal(err) {
		t.Fatalf("error=%v terminal=%t", err, IsTerminal(err))
	}
	if len(result.Authorizations) != 1 ||
		result.Authorizations[0].ErrorCode != CodeChallengePublishFailed ||
		result.Authorizations[0].CleanupErrorCode != CodeChallengeCleanupFailed {
		t.Fatalf("result=%+v", result)
	}
	operations.mu.Lock()
	item := operations.items[operationKey(request.ScopeID, request.OperationID)]
	operations.mu.Unlock()
	if item == nil || item.lease.State.Status != OperationFailed ||
		item.lease.State.FailureCode != CodeChallengePublishFailed {
		t.Fatalf("operation=%+v", item)
	}
}

func TestRetryableFailureDeterministicKinds(t *testing.T) {
	for _, kind := range []string{"credentials", "zone", "quota"} {
		err := phaseFailure(CodeChallengePublishFailed, &fakePublishDetail{kind: kind})
		if retryableFailure(err) {
			t.Fatalf("kind %s must not be retryable", kind)
		}
	}
	for _, kind := range []string{"limited", "timeout", "unavailable"} {
		err := phaseFailure(CodeChallengePublishFailed, &fakePublishDetail{kind: kind})
		if !retryableFailure(err) {
			t.Fatalf("kind %s must stay retryable", kind)
		}
	}
}

// #9 stock order: already in cleanup-retry state, cleanup itself fails with
// credentials rejected. That is deterministic: terminal, not another retry,
// and the public reason keeps the classified detail.
func TestCleanupCredentialsFailureIsTerminal(t *testing.T) {
	err := phaseFailure(CodeChallengeCleanupFailed, &fakePublishDetail{kind: "credentials"})
	if retryableFailure(err) {
		t.Fatal("cleanup credentials failure must not be retryable")
	}
	if got := PublicReason(err); got != "dns01|credentials|example.test|_acme-challenge.failure.example.test" {
		t.Fatalf("PublicReason=%q", got)
	}
	for _, kind := range []string{"limited", "timeout", "unavailable"} {
		if !retryableFailure(phaseFailure(CodeChallengeCleanupFailed, &fakePublishDetail{kind: kind})) {
			t.Fatalf("cleanup kind %s must stay retryable", kind)
		}
	}
}
