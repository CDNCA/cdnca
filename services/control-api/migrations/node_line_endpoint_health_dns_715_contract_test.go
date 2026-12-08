package migrations

import (
	"strings"
	"testing"
)

func TestNodeLineEndpointHealthDNS715Contract(t *testing.T) {
	up, err := FS.ReadFile("715_node_line_endpoint_health_dns.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	down, err := FS.ReadFile("715_node_line_endpoint_health_dns.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	old, err := FS.ReadFile("501_node_line_endpoint_published_per_carrier.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"714_dns_reconcile_not_applied_retry", "ERRCODE='P7150'", "LEFT JOIN node_line_endpoint_health health", "endpoint.node_id IS NOT NULL AND health.status = 'unhealthy'", "revision.failure_threshold::bigint * revision.probe_interval_ms", "revision.probe_timeout_ms + revision.failure_debounce_ms", "online_total = 0", "PARTITION BY tenant_scope_id, line_group_id, config_revision, carrier, address_family"} {
		if !strings.Contains(string(up), want) {
			t.Errorf("up missing %q", want)
		}
	}
	view := func(source []byte) string {
		s := string(source)
		return s[strings.Index(s, "CREATE OR REPLACE VIEW node_line_endpoint_published"):]
	}
	if view(down) != view(old) {
		t.Fatal("715 down must restore the exact 501 view")
	}
	for name, raw := range map[string][]byte{"up": up, "down": down} {
		s := string(raw)
		for _, forbidden := range []string{"DROP VIEW", "UPDATE node_line_endpoints", "UPDATE node_line_endpoint_health", "UPDATE cname_", "DELETE FROM"} {
			if strings.Contains(s, forbidden) {
				t.Errorf("%s changes stored facts: %s", name, forbidden)
			}
		}
	}
}
