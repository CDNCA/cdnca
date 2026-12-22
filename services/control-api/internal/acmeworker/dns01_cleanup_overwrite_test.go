package acmeworker

import (
	"context"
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
	var joined interface{ Unwrap() []error }
	if !errors.As(err, &joined) || len(joined.Unwrap()) != 2 || ErrorCodeOf(joined.Unwrap()[1]) != CodeChallengeCleanupFailed {
		t.Fatalf("terminal publish lost its cleanup diagnostic: %v", err)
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

func TestCleanupTimeoutRetainsTheCorrectPhase(t *testing.T) {
	err := phaseFailure(CodeChallengeCleanupFailed, errors.Join(context.DeadlineExceeded, &fakePublishDetail{kind: "timeout"}))
	if ErrorCodeOf(err) != CodeChallengeCleanupFailed || !retryableFailure(err) ||
		PublicReason(err) != "dns01|timeout|example.test|_acme-challenge.failure.example.test" {
		t.Fatalf("cleanup timeout=%v reason=%q", err, PublicReason(err))
	}
	if got := PublicReason(TerminalFailure(CodeChallengeCleanupFailed, &fakePublishDetail{kind: "unconfirmed"})); got != "" {
		t.Fatalf("cleanup reported HTTP publication detail: %q", got)
	}
}

func TestPermanentDNSCleanupIsNotRepeatedDuringSettlement(t *testing.T) {
	for _, publishFails := range []bool{false, true} {
		protocol := newProtocolServer(t, testNow, protocolOptions{})
		records := &challengeRecords{deleteError: &fakePublishDetail{kind: "credentials"}}
		want := CodeChallengeCleanupFailed
		if publishFails {
			records.presentError = &fakePublishDetail{kind: "quota"}
			want = CodeChallengePublishFailed
		}
		worker := newTestWorker(t, protocol, nil, records, &memoryCertificates{items: make(map[string]IssuedCertificate)}, nil)
		_, err := worker.Issue(t.Context(), validIssueRequest(ChallengeDNS01, "failure.example.test"))
		if ErrorCodeOf(err) != want || !IsTerminal(err) || len(records.deleted) != 1 {
			t.Errorf("publishFails=%t terminal=%t error=%v DNS deletes=%d", publishFails, IsTerminal(err), err, len(records.deleted))
		}
		cleanup := err
		if publishFails {
			var joined interface{ Unwrap() []error }
			if !errors.As(err, &joined) || len(joined.Unwrap()) != 2 {
				t.Fatalf("missing cleanup failure: %v", err)
			}
			cleanup = joined.Unwrap()[1]
		}
		if got := PublicReason(cleanup); got != "dns01|credentials|example.test|_acme-challenge.failure.example.test" {
			t.Errorf("publishFails=%t lost cleanup reason %q", publishFails, got)
		}
	}
}

func TestRejectedDNSRecoveryRunsOnceWhenPublishReturnedNoHandle(t *testing.T) {
	protocol := newProtocolServer(t, testNow, protocolOptions{})
	records := &recoverableChallengeRecords{
		challengeRecords: &challengeRecords{
			presentError:  &fakePublishDetail{kind: "credentials"},
			presentHandle: &RemoteTXTHandle{},
		},
		recoverError: &fakePublishDetail{kind: "credentials"},
	}
	worker := newTestWorker(t, protocol, nil, records, &memoryCertificates{items: make(map[string]IssuedCertificate)}, nil)
	_, err := worker.Issue(t.Context(), validIssueRequest(ChallengeDNS01, "failure.example.test"))
	if ErrorCodeOf(err) != CodeChallengePublishFailed || !IsTerminal(err) || len(records.recovered) != 1 || len(records.deleted) != 0 {
		t.Fatalf("publish error=%v terminal=%t recoveries=%d deletes=%d", err, IsTerminal(err), len(records.recovered), len(records.deleted))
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
