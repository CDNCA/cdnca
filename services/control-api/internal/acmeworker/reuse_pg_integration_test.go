//go:build integration

package acmeworker

import (
	"context"
	"testing"
	"time"
)

func TestPGThreeReusedAuthorizations(t *testing.T) {
	fixture := newPGFixtureAt47(t)
	now := fixture.databaseNow(t)
	protocol := newProtocolServer(t, now, protocolOptions{reusedValidAuthorizations: true})
	records := &challengeRecords{}
	certificates := &memoryCertificates{items: make(map[string]IssuedCertificate)}
	worker := newTestWorker(t, protocol, records, records, certificates, func(config *Config) {
		config.LeaseDuration = config.OrderTimeout + config.CleanupTimeout + 5*time.Second
	})
	worker.deps.Operations = fixture.store
	worker.config.Clock = func() time.Time { return now }
	request := validIssueRequest(ChallengeHTTP01, "a.example.test", "b.example.test", "c.example.test")
	request.TenantID = fixture.addTenant(t)
	request.ScopeID = request.TenantID
	setRequestOrderID(&request, "pg-three-reused")
	fixture.bindIssueRequest(t, request)
	result, err := worker.Issue(context.Background(), request)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if protocol.newOrderAttempts != 1 || certificates.saveCalls != 1 || len(records.published) != 0 || len(result.Certificate.ChainDER) == 0 {
		t.Fatal("unexpected order count or publication")
	}
}
