package dashboard

import (
	"encoding/json"
	"testing"
)

func TestPostgresAgentHealthExcludesDisabled(t *testing.T) {
	f, cleanup := newDashboardFixture(t)
	defer cleanup()
	if _, err := f.pool.Exec(t.Context(), `UPDATE nodes SET admin_state='disabled' WHERE name='OBS tenant A node'`); err != nil {
		t.Fatal(err)
	}
	query, err := NewQuery(AudienceAdmin, "seven_days", "UTC", f.now)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := f.store.Admin(t.Context(), f.platformActor, query)
	if err != nil {
		t.Fatal(err)
	}
	n := admin.NodeHealth.Value
	if n == nil || n.Total != 0 || n.StaleOrOffline != 0 || n.PresenceMissing != 0 || admin.Network.Value == nil || admin.Network.Value.NodesTotal != 1 {
		t.Fatalf("health=%+v network=%+v", n, admin.Network.Value)
	}
	raw, err := json.Marshal(n)
	if err != nil {
		t.Fatal(err)
	}
	var data map[string]json.RawMessage
	if err := json.Unmarshal(raw, &data); err != nil || string(data["disabled"]) != "1" {
		t.Fatalf("missing disabled count %s", raw)
	}
}
