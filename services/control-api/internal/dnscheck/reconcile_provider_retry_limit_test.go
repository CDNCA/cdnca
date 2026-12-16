package dnscheck

import (
	"testing"
	"time"
)

func TestDurableProviderRateLimitStopsAfterFiveRetries(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	checker, request := newHealthyReconcileFixture(t, now)
	provider := &fakeProviderAdapter{revision: request.Provider.Revision}
	reconciler := newTestReconciler(t, checker, provider, now, func(config *ReconcilerConfig) {
		config.ProviderAttempts = 1
	})
	prepared, err := reconciler.PrepareApply(ReconcileRequest{
		IdempotencyKey: "provider-rate-limit-budget", Check: request,
	})
	if err != nil {
		t.Fatal(err)
	}
	provider.mutate = func(_ *fakeProviderAdapter, _ int, _ ProviderMutation) (ProviderMutationResult, error) {
		return ProviderMutationResult{}, &ProviderError{
			Class: ProviderErrorTransient, Code: "provider_rate_limited", RetryAfter: time.Second,
		}
	}

	current := prepared.Result
	for range MaximumProviderCallsPerOperation + 1 {
		current, err = reconciler.ResumeApply(t.Context(), prepared, current, nil)
		if err != nil {
			t.Fatalf("ResumeApply() error = %v", err)
		}
		if current.Status == TaskFailed {
			break
		}
	}
	_, _, mutations := provider.snapshot()
	if len(mutations) != MaximumProviderCallsPerOperation ||
		current.Status != TaskFailed ||
		current.ErrorCode != ProviderRetriesExhaustedCode ||
		current.Operations[0].Status != OperationPermanentFailed ||
		current.Operations[0].Attempts != MaximumProviderCallsPerOperation {
		t.Fatalf("calls=%d result=%+v, want a terminal failure after %d provider calls",
			len(mutations), current, MaximumProviderCallsPerOperation)
	}
	for _, mutation := range mutations[1:] {
		if mutation.ClientRequestID != mutations[0].ClientRequestID {
			t.Fatal("provider retries changed the idempotency identity")
		}
	}
}

func TestDurableUnknownProviderOutcomeStopsAtRetryBudget(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	checker, request := newHealthyReconcileFixture(t, now)
	provider := &fakeProviderAdapter{revision: request.Provider.Revision}
	reconciler := newTestReconciler(t, checker, provider, now, func(config *ReconcilerConfig) {
		config.ProviderAttempts = 1
	})
	prepared, err := reconciler.PrepareApply(ReconcileRequest{
		IdempotencyKey: "provider-outcome-recovery-budget", Check: request,
	})
	if err != nil {
		t.Fatal(err)
	}
	provider.mutate = func(provider *fakeProviderAdapter, call int, mutation ProviderMutation) (ProviderMutationResult, error) {
		if call > MaximumProviderCallsPerOperation {
			t.Fatalf("provider call %d exceeded the bounded retry budget", call)
		}
		return ProviderMutationResult{}, &ProviderError{
			Class: ProviderErrorTransient, Code: "provider_recovery_pending", RetryAfter: time.Second,
		}
	}

	current := prepared.Result
	for range MaximumProviderCallsPerOperation + 1 {
		current, err = reconciler.ResumeApply(t.Context(), prepared, current, nil)
		if err != nil {
			t.Fatalf("ResumeApply() error = %v", err)
		}
		if current.Status == TaskFailed {
			break
		}
	}
	_, _, mutations := provider.snapshot()
	if len(mutations) != MaximumProviderCallsPerOperation ||
		current.Status != TaskFailed ||
		current.ErrorCode != ProviderOutcomeUnconfirmedCode ||
		current.Operations[0].Status != OperationPermanentFailed ||
		current.Operations[0].ErrorCode != ProviderOutcomeUnconfirmedCode ||
		current.Operations[0].Attempts != MaximumProviderCallsPerOperation {
		t.Fatalf("calls=%d result=%+v, want an unconfirmed terminal outcome after %d provider calls",
			len(mutations), current, MaximumProviderCallsPerOperation)
	}
	for _, mutation := range mutations[1:] {
		if mutation.ClientRequestID != mutations[0].ClientRequestID {
			t.Fatal("unknown-outcome recovery changed the idempotency identity")
		}
	}
}
