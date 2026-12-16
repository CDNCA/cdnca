//go:build integration

package dnsacme

import (
	"errors"
	"testing"

	"github.com/cdnca/cdnca/services/control-api/internal/database/databasetest"
	"github.com/google/uuid"
)

func TestPlatformZoneSearchIDN(t *testing.T) {
	pool := databasetest.MigratedPool(t, nil)
	actor := Actor{ScopeKind: "platform", ScopeID: uuid.New(), UserID: uuid.New()}
	if _, err := pool.Exec(t.Context(), `INSERT INTO access_scopes(id,kind) VALUES($1,'platform')`, actor.ScopeID); err != nil {
		t.Fatal(err)
	}
	const ascii = "xn--fsqu00a.xn--0zwm56d"
	doc := platformDocument{Zones: []platformZoneV{
		{ID: uuid.New(), DisplayID: 1, Name: "other.example"},
		{ID: uuid.New(), DisplayID: 2, Name: ascii},
	}}
	if _, err := pool.Exec(t.Context(), `INSERT INTO platform_system_other_settings(platform_scope_id,revision,settings,updated_at)
		VALUES($1,1,jsonb_build_object('dns_config',$2::jsonb),now())`, actor.ScopeID, doc); err != nil {
		t.Fatal(err)
	}
	service := NewService(NewStore(pool), nil)
	query := PlatformZoneQuery{Page: 1, Limit: 1}
	for _, query.Search = range []string{"例子.测试", ascii, "例子", "XN--FSQU00A"} {
		page, err := service.ListPlatformZones(t.Context(), actor, query)
		if err != nil || page.Total != 1 || len(page.Items) != 1 || page.Items[0].ID != doc.Zones[1].ID {
			t.Errorf("search=%q total=%d err=%v", query.Search, page.Total, err)
		}
	}
	actor.ScopeKind = "tenant"
	if _, err := service.ListPlatformZones(t.Context(), actor, query); !errors.Is(err, ErrPlatformOnly) {
		t.Fatalf("tenant zone list: %v", err)
	}
}
