package dnsproviderremote

import (
	"context"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
)

type recoveryWindowAuthority struct {
	*fakeReconcileAuthority
	delay time.Duration
}

func (authority recoveryWindowAuthority) AcquireMutationClaim(ctx context.Context, mutation dnscheck.ProviderMutation) (MutationClaim, error) {
	claim, err := authority.fakeReconcileAuthority.AcquireMutationClaim(ctx, mutation)
	claim.RecoveryNotBefore = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	claim.RecoveryRetryAfter = authority.delay
	return claim, err
}

func TestReconcileRecoveryUsesAuthorityWindowWithoutLocalClock(t *testing.T) {
	for _, test := range []struct{ delay, want time.Duration }{
		{3 * time.Minute, 3 * time.Minute}, {2 * time.Hour, time.Hour}, {0, time.Second}, {-time.Second, time.Second},
	} {
		t.Run(test.delay.String(), func(t *testing.T) {
			authority := recoveryWindowAuthority{fakeReconcileAuthority: &fakeReconcileAuthority{
				revision: 7, providerType: providerCloudflare, claimState: MutationUncertain,
			}, delay: test.delay}
			remote := &postMutationRetryAfterRemote{}
			adapter, err := NewReconcileAdapter(authority, remote)
			if err != nil {
				t.Fatal(err)
			}
			mutation := testAdapterMutation("recovery-database-window")
			_, err = adapter.Mutate(t.Context(), mutation)
			assertPostMutationRecoveryError(t, err, "provider_recovery_pending", test.want,
				deterministicProviderRequestID(mutation.ClientRequestID))
			if remote.calls != 0 || remote.mutates != 0 || authority.finalized != 0 {
				t.Fatal("provider was contacted before the authority's recovery window")
			}
		})
	}
}
