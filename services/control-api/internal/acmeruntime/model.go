package acmeruntime

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/acmeworker"
	"github.com/google/uuid"
)

var (
	ErrInvalidInput           = errors.New("acme_runtime_invalid_input")
	ErrConflict               = errors.New("acme_runtime_conflict")
	ErrLeaseLost              = errors.New("acme_runtime_lease_lost")
	ErrUnsupportedKeyMaterial = errors.New("acme_runtime_unsupported_key_material")
)

type Issuer interface {
	Issue(context.Context, acmeworker.IssueRequest) (acmeworker.IssueResult, error)
}

type Config struct {
	DirectoryURL  string
	Contacts      []string
	AcceptTerms   bool
	LeaseDuration time.Duration
	SettleTimeout time.Duration
	RetryBase     time.Duration
	RetryMaximum  time.Duration
	MaxAttempts   int
}

func DefaultConfig(directoryURL string, contacts []string) Config {
	return Config{
		DirectoryURL: directoryURL, Contacts: append([]string(nil), contacts...), AcceptTerms: true,
		LeaseDuration: 10 * time.Minute, SettleTimeout: 30 * time.Second,
		RetryBase: time.Minute, RetryMaximum: time.Hour, MaxAttempts: 10,
	}
}

type Lease struct {
	OutboxID  uuid.UUID
	ScopeID   uuid.UUID
	OrderID   uuid.UUID
	Token     uuid.UUID
	Attempt   int
	ExpiresAt time.Time
	Payload   json.RawMessage
	// PreviousErrorCode/Reason are the failure the previous attempt settled
	// with, captured by claim before it clears the outbox columns (the
	// outbox trigger requires them NULL while processing). settleFailure
	// uses them so a cleanup-only failure does not overwrite the original
	// failure the order displays (#9).
	PreviousErrorCode   string
	PreviousErrorReason string
}

type DispatchOutcome string

const (
	OutcomeIdle      DispatchOutcome = "idle"
	OutcomeCompleted DispatchOutcome = "completed"
	OutcomeRetry     DispatchOutcome = "retry_scheduled"
	OutcomeExhausted DispatchOutcome = "exhausted"
)

type DispatchResult struct {
	Outcome   DispatchOutcome
	OutboxID  uuid.UUID
	OrderID   uuid.UUID
	Attempt   int
	ErrorCode string
}

type runtimeError struct {
	code string
	err  error
	// reason is the user-facing failure_reason (Chinese, next step) when the
	// code alone does not say what to fix; empty for most codes.
	reason string
}

func (e *runtimeError) Error() string { return e.code }
func (e *runtimeError) Unwrap() error { return e.err }

func codedError(code string, err error) error {
	return &runtimeError{code: code, err: err}
}
