package acmeworker

import (
	"context"
	"crypto/x509"
	"slices"
	"testing"
	"time"
)

func TestResumeWithRemoteOrderAhead(t *testing.T) {
	for _, status := range []string{"processing", "valid"} {
		t.Run(status, func(t *testing.T) {
			protocol := newProtocolServer(t, testNow, protocolOptions{reusedValidAuthorizations: true, finalizeProcessing: status == "processing"})
			records := &challengeRecords{}
			certificates := &memoryCertificates{items: make(map[string]IssuedCertificate)}
			now := testNow
			worker := newTestWorker(t, protocol, records, records, certificates, func(c *Config) { c.Clock = func() time.Time { return now } })
			store := worker.deps.Operations.(*memoryOperations)
			store.afterAdvance = panicOnEvent("order_created")
			req := validIssueRequest(ChallengeHTTP01, "reused.example.test")
			executeUntilCrash(t, worker, req)
			store.afterAdvance = nil

			// The CA has finalized the existing order while this worker was offline.
			key := worker.deps.Signers.(*memorySigners).keys["certificate-key"]
			protocol.mu.Lock()
			protocol.chainPEM = protocol.issueChain(&x509.CertificateRequest{DNSNames: req.Domains, PublicKey: key.Public()})
			protocol.finalized = true
			protocol.mu.Unlock()
			now = now.Add(worker.config.LeaseDuration + time.Second)
			var events []string
			store.beforeAdvance = func(event string) { events = append(events, event) }
			result, err := worker.Issue(context.Background(), req)
			want := []string{"authorizing", "authorization_ready", "finalize_intent", "certificate_saved", "completed"}
			if err != nil || len(result.Certificate.ChainDER) == 0 || !slices.Equal(events, want) ||
				protocol.newOrderAttempts != 1 || len(records.published) > 0 {
				t.Fatalf("resume: error %v events %v", err, events)
			}
		})
	}
}
