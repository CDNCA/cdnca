//go:build integration

package dnsproviderremotesource

import (
	"context"
	"testing"

	"github.com/cdnca/cdnca/services/control-api/internal/database"
	"github.com/cdnca/cdnca/services/control-api/internal/dnscheck"
	"github.com/cdnca/cdnca/services/control-api/internal/dnsproviderremote"
)

type siteAutoDNSStaticApex struct{}

func (siteAutoDNSStaticApex) ResolveZoneApex(context.Context, string, map[string]string, string) (string, error) {
	return "example.com", nil
}

type siteAutoDNSAppliedUnknownRemote struct {
	records []dnsproviderremote.ZoneRecord
	writes  int
}

func (remote *siteAutoDNSAppliedUnknownRemote) ListZoneRecords(_ context.Context, _ dnsproviderremote.ProviderConfig,
	owner string) ([]dnsproviderremote.ZoneRecord, error) {
	records := make([]dnsproviderremote.ZoneRecord, 0, len(remote.records))
	for _, record := range remote.records {
		if record.Name == owner {
			records = append(records, record)
		}
	}
	return records, nil
}

func (remote *siteAutoDNSAppliedUnknownRemote) Mutate(_ context.Context, _ dnsproviderremote.ProviderConfig,
	operation dnscheck.ProviderOperation) (string, error) {
	remote.writes++
	remote.records = append(remote.records, dnsproviderremote.ZoneRecord{
		ID: "record-1", Name: operation.Name, Type: operation.Type,
		Value: operation.Value, TTL: operation.TTL, Line: operation.Line,
	})
	return "", &dnsproviderremote.Error{Code: dnsproviderremote.CodeTimeout, Temporary: true}
}

func TestSiteAutoDNSUnknownAppliedWriteIsObservedBeforeRetry(t *testing.T) {
	pool := openSourcePG17(t)
	if err := database.Migrate(t.Context(), pool, "up"); err != nil {
		t.Fatal(err)
	}
	tenant := seedSourceTenant(t, pool, "site-auto-dns-unknown")
	cipher := mustSourceCipher(t, "site-auto-dns-unknown-key", 62)
	providerID := insertSourceProvider(t, pool, tenant, "dnspod_cn", "verified", cipher,
		`{"dp_id":"1","dp_key":"secret-auto-dns-key"}`)
	siteID := insertSourceReconcileSite(t, pool, tenant, "www.example.com")
	source := New(pool, cipher)
	source.UseZoneApexResolver(siteAutoDNSStaticApex{})
	remote := &siteAutoDNSAppliedUnknownRemote{}
	writer, err := NewSiteAutoDNSWriter(source, remote)
	if err != nil {
		t.Fatal(err)
	}

	const target = "s1.cdn.example.net"
	_, err = writer.Point(t.Context(), tenant.scopeID, siteID, providerID, "www.example.com", target)
	if err == nil || !AutoDNSFailureTemporary(err) {
		t.Fatalf("first Point = %v, want temporary unknown result", err)
	}
	change, err := writer.Point(t.Context(), tenant.scopeID, siteID, providerID, "www.example.com", target)
	if err != nil || change.Changed || change.Before != target || remote.writes != 1 {
		t.Fatalf("retry Point = %+v, %v; writes=%d, want observed record and one write", change, err, remote.writes)
	}
}
