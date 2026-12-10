package dnsproviderremotesource

import (
	"errors"
	"fmt"
	"testing"

	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestMapClaimErrorKeepsAuthorityAndUnrelatedUniqueConflicts(t *testing.T) {
	for _, test := range []struct {
		code, constraint string
	}{
		{code: "P8902"},
		{code: "P8903"},
		{code: "23505", constraint: "dns_reconcile_provider_mutation_claims_pkey"},
		{code: "23505", constraint: "dns_reconcile_provider_mutation_claims_active_zone_idx"},
		{code: "23505", constraint: "dns_reconcile_provider_mutation_claims_active_zone_idx_other"},
		{code: "23505", constraint: "another_unique_constraint"},
		{code: "23505"},
	} {
		t.Run(test.code+"/"+test.constraint, func(t *testing.T) {
			err := fmt.Errorf("claim transaction: %w", &pgconn.PgError{Code: test.code, ConstraintName: test.constraint})
			if got := mapClaimError(err); !errors.Is(got, dnscheck.ErrProviderRevisionConflict) {
				t.Fatalf("mapClaimError=%v, want revision conflict", got)
			}
		})
	}
	if got := mapClaimError(dnscheck.ErrProviderRevisionConflict); !errors.Is(got, dnscheck.ErrProviderRevisionConflict) {
		t.Fatalf("explicit revision conflict=%v", got)
	}
	if got := mapClaimError(&pgconn.PgError{Code: "23503"}); !errors.Is(got, ErrUnavailable) {
		t.Fatalf("other database error=%v", got)
	}
}
