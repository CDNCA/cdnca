package site

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func TestBuildAccessReadinessDomainResultsOnlyMatchCurrentTarget(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	checked := now.Add(-time.Minute)
	want := []DNSDomainResult{
		{Domain: "first.example.test"},
		{Domain: "second.example.test", Code: DNSPointsElsewhere, Observed: []string{"old.cdn.example.test"}},
	}
	for _, test := range []struct {
		name   string
		change func(*accessFacts)
		expose bool
	}{
		{name: "current mixed results", expose: true},
		{name: "current domains reordered", expose: true, change: func(f *accessFacts) {
			f.Domains = []string{"second.example.test", "first.example.test"}
		}},
		{name: "current cname case differs", expose: true, change: func(f *accessFacts) {
			f.CNAME = "EDGE.CDN.EXAMPLE.TEST"
		}},
		{name: "current successful check", expose: true, change: func(f *accessFacts) {
			f.DNS.OK, f.DNS.Detail = true, ""
			f.DNS.Results = []DNSDomainResult{{Domain: "first.example.test"}, {Domain: "second.example.test"}}
		}},
		{name: "old cname", change: func(f *accessFacts) { f.DNS.CNAME = "old.cdn.example.test" }},
		{name: "another domain", change: func(f *accessFacts) {
			f.Domains = []string{"first.example.test", "third.example.test"}
		}},
		{name: "domain added", change: func(f *accessFacts) {
			f.Domains = append(f.Domains, "third.example.test")
		}},
		{name: "domain removed", change: func(f *accessFacts) { f.Domains = f.Domains[:1] }},
		{name: "unchecked", change: func(f *accessFacts) { f.DNS.CheckedAt = nil }},
		{name: "empty current results", change: func(f *accessFacts) { f.DNS.Results = nil }},
		{name: "no stored check", change: func(f *accessFacts) { f.DNS = nil }},
		{name: "waiting cname", change: func(f *accessFacts) { f.CNAME = "" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			facts := accessFacts{
				CNAME: "edge.cdn.example.test", Domains: []string{"first.example.test", "second.example.test"},
				DNS: &dnsCheckRow{Detail: DNSPointsElsewhere, CNAME: "edge.cdn.example.test",
					Domains: []string{"first.example.test", "second.example.test"}, CheckedAt: &checked, Results: want},
			}
			if test.change != nil {
				test.change(&facts)
			}
			check := readinessDNSCheckJSON(t, buildAccessReadiness(facts, now))
			raw, present := check["domain_results"]
			if present != test.expose {
				t.Fatalf("domain_results present=%v, want %v: %s", present, test.expose, raw)
			}
			if !test.expose {
				return
			}
			var got []DNSDomainResult
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, facts.DNS.Results) {
				t.Fatalf("domain results=%+v, want %+v", got, facts.DNS.Results)
			}
			var entries []map[string]json.RawMessage
			if err := json.Unmarshal(raw, &entries); err != nil {
				t.Fatal(err)
			}
			if _, ok := entries[0]["code"]; ok {
				t.Fatal("a passing domain must omit its empty code")
			}
			if _, ok := entries[0]["observed"]; ok {
				t.Fatal("a passing domain must omit its empty observed values")
			}
		})
	}
}

func readinessDNSCheckJSON(t *testing.T, readiness AccessReadiness) map[string]json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(readiness)
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Checks []map[string]json.RawMessage `json:"checks"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	var dns map[string]json.RawMessage
	for _, check := range payload.Checks {
		if string(check["code"]) == `"dns_resolved"` {
			dns = check
		} else if _, present := check["domain_results"]; present {
			t.Fatalf("non-DNS check exposes domain results: %s", raw)
		}
	}
	if dns == nil {
		t.Fatalf("no DNS check in readiness: %s", raw)
	}
	return dns
}
