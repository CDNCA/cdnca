//go:build integration

package dnsreconcile

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
	"github.com/cdnca/cdnca/services/control-api/internal/dnspropagation"
	"github.com/cdnca/cdnca/services/control-api/internal/jobstate"
	"github.com/google/uuid"
)

type waitingRecoveryProvider struct {
	*testProvider
	pending bool
	calls   int
}

func (provider *waitingRecoveryProvider) Mutate(ctx context.Context, mutation dnscheck.ProviderMutation) (dnscheck.ProviderMutationResult, error) {
	provider.calls++
	if provider.pending {
		return dnscheck.ProviderMutationResult{}, &dnscheck.ProviderError{
			Class: dnscheck.ProviderErrorTransient, Code: "provider_recovery_pending", RetryAfter: 3 * time.Minute,
			ProviderRequestID: "isolated-pending-receipt",
		}
	}
	return provider.testProvider.Mutate(ctx, mutation)
}

func TestPostgresRecoveryWaitAndFinalAttemptRelease(t *testing.T) {
	pool := openDNSReconcileStoreDatabase(t)
	for _, test := range []struct{ propagation, exhaust bool }{{true, false}, {true, true}, {false, false}, {false, true}} {
		t.Run(fmt.Sprintf("propagation=%v/exhaust=%v", test.propagation, test.exhaust), func(t *testing.T) {
			exhaust := test.exhaust
			clock := &dnsReconcileStoreClock{value: time.Now().UTC().Truncate(time.Microsecond)}
			store := newDNSReconcileStore(t, pool, clock)
			tenantID, siteID := seedDNSReconcileStoreSite(t, pool, fmt.Sprintf("recovery52_%v_%v", test.propagation, exhaust))
			request, _ := dnsReconcileStoreRequest(t, pool, tenantID, siteID, fmt.Sprintf("recovery52-%v-%v", test.propagation, exhaust), "192.0.2.10")
			request.Check.Provider.Records = nil
			provider := &waitingRecoveryProvider{testProvider: &testProvider{revision: request.Check.Provider.Revision}, pending: true}
			config := defaultN22RuntimeConfig(clock.Now)
			config.PropagationEnabled = test.propagation
			authority, err := dnscheck.NewResolverEndpoint("udp", netip.MustParseAddr("192.0.2.10").String(), 53)
			if err != nil {
				t.Fatal(err)
			}
			public, err := dnscheck.NewResolverEndpoint("udp", netip.MustParseAddr("198.51.100.10").String(), 53)
			if err != nil {
				t.Fatal(err)
			}
			policy, err := dnscheck.NewEndpointPolicy(authority, public)
			if err != nil {
				t.Fatal(err)
			}
			checker, err := dnscheck.NewChecker(dnscheck.Config{Resolver: testResolver{value: "192.0.2.10"},
				EndpointPolicy: policy, AuthoritativeResolvers: []dnscheck.NamedResolver{{Name: "authority", Endpoint: authority}},
				PublicResolvers: []dnscheck.NamedResolver{{Name: "public", Endpoint: public}},
				QueryTimeout:    time.Second, Attempts: 1, MaxCNAMEDepth: 4, Now: clock.Now})
			if err != nil {
				t.Fatal(err)
			}
			runtime, err := NewRuntime(config, RuntimeDependencies{
				Store: store, ProviderResolver: &testProviderResolver{provider: provider}, Entitlement: testEntitlement{},
				CheckerResolver: &testCheckerResolver{checker: checker},
				Propagation: PropagationDependencies{Engine: &propagationEngineRecorder{}, RetryStates: &propagationRetryStoreRecorder{},
					ContextResolver: &propagationContextResolverRecorder{context: PropagationContext{
						ScopeID: uuid.New(), ProviderID: uuid.New(), ZoneID: request.Check.Provider.ZoneID, Zone: "example.test"}},
					Policy: dnspropagation.ProviderRetryPolicy{BaseDelay: time.Second, MaxDelay: time.Minute,
						BudgetWindow: time.Hour, CircuitOpen: time.Minute, AttemptsPerZone: 20, TransientFailuresToOpen: 3}},
			})
			if err != nil {
				t.Fatal(err)
			}
			queued, err := runtime.Apply(t.Context(), request)
			if err != nil {
				t.Fatal(err)
			}
			var before []byte
			if err := pool.QueryRow(t.Context(), `SELECT to_jsonb(site) FROM sites site WHERE id=$1`, siteID).Scan(&before); err != nil {
				t.Fatal(err)
			}
			rounds := 2
			if exhaust {
				rounds = 20
			}
			for round := 1; round <= rounds; round++ {
				if !exhaust && round == 2 {
					provider.pending = false
				}
				tasks, err := runtime.RunOnce(t.Context(), tenantID, "recovery52-worker", 1)
				if err != nil || len(tasks) != 1 {
					t.Fatalf("round %d run=(%+v,%v)", round, tasks, err)
				}
				latest := tasks[0]
				if round == rounds {
					wantState, wantStatus := jobstate.StateSucceeded, dnscheck.TaskCommitted
					if exhaust {
						wantState, wantStatus = jobstate.StateFailed, dnscheck.TaskFailed
					}
					if latest.Job.State != wantState || latest.Result.Status != wantStatus || latest.Job.Attempt != uint32(round) {
						t.Fatalf("final round %d job=%s result=%s code=%s attempt=%d", round, latest.Job.State,
							latest.Result.Status, latest.Result.ErrorCode, latest.Job.Attempt)
					}
					if exhaust && (latest.Result.Operations[0].Status != dnscheck.OperationTransientFailed ||
						latest.Result.Operations[0].ErrorCode != "provider_recovery_pending" || latest.Result.Operations[0].RetryAfter != 0) {
						t.Fatalf("final recovery is not a durable pending failure: %+v", latest.Result.Operations[0])
					}
					break
				}
				if latest.Job.State != jobstate.StateQueued || latest.Result.Status != dnscheck.TaskPropagating {
					t.Fatalf("waiting job=%s result=%s", latest.Job.State, latest.Result.Status)
				}
				calls := provider.calls
				for range 20 {
					if early, err := runtime.RunOnce(t.Context(), tenantID, "recovery52-other-worker", 1); err != nil || len(early) != 0 {
						t.Fatalf("early second worker=(%+v,%v)", early, err)
					}
				}
				if provider.calls != calls {
					t.Fatal("waiting consumed provider attempts")
				}
				var notBefore time.Time
				if err := pool.QueryRow(t.Context(), `SELECT claimable_at FROM background_jobs WHERE id=$1`, queued.ID).Scan(&notBefore); err != nil {
					t.Fatal(err)
				}
				wait := notBefore.Sub(clock.Now())
				if wait < 3*time.Minute || wait > 198*time.Second {
					t.Fatalf("one safe-window defer=%s", wait)
				}
				clock.Advance(wait + time.Millisecond)
			}
			var hasLease bool
			var attempts, yields int
			var after []byte
			if err := pool.QueryRow(t.Context(), `SELECT lease_id IS NOT NULL,
				(SELECT count(*) FROM background_job_attempts WHERE job_id=job.id),
				(SELECT count(*) FROM background_job_yield_facts_115 WHERE job_id=job.id)
				FROM background_jobs job WHERE id=$1`, queued.ID).Scan(&hasLease, &attempts, &yields); err != nil {
				t.Fatal(err)
			}
			if hasLease || attempts != rounds || yields != rounds-1 {
				t.Fatalf("final lease=%v attempts=%d yields=%d", hasLease, attempts, yields)
			}
			if err := pool.QueryRow(t.Context(), `SELECT to_jsonb(site) FROM sites site WHERE id=$1`, siteID).Scan(&after); err != nil {
				t.Fatal(err)
			}
			if string(before) != string(after) {
				t.Fatal("provider wait or failure changed the site's last known configuration")
			}
		})
	}
}
