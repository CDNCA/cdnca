package site

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/cdnca/cdnca/services/control-api/internal/cnameallocation"
	"github.com/google/uuid"
)

func addSiteCNAMEChangeZone(t *testing.T, f *cnameLabelFixture, name, status string, retired bool) {
	t.Helper()
	_, err := f.pool.Exec(t.Context(), `INSERT INTO dns_zones(id,scope_id,provider_id,name,status,allocation_disabled,created_by_user_id,updated_by_user_id)
		SELECT $1,$2,id,$3,$4,$5,$6,$6 FROM dns_providers WHERE scope_id=$2 LIMIT 1`,
		uuid.New(), f.owner.ScopeID, name, status, retired, f.owner.UserID)
	if err != nil {
		t.Fatal(err)
	}
}

func TestSiteCNAMEChangeSpecifiedRandomAndReplay(t *testing.T) {
	f := newCNAMELabelFixture(t)
	addSiteCNAMEChangeZone(t, f, "other.cdnca.com", "draft", false)
	item := f.createSite(t, "cname-change.example.com")
	if state, code := f.runIntent(t, *item.CNAMETaskID); state != "succeeded" {
		t.Fatalf("initial intent: %s/%s", state, code)
	}
	f.completeAllocation(t, item.ID)
	before, err := f.service.Get(t.Context(), f.owner, item.ID)
	if err != nil {
		t.Fatal(err)
	}
	options, err := f.service.GetCNAMEOptions(t.Context(), f.owner, item.ID)
	if err != nil || !options.AllowCustomLabel || options.FollowsPackage ||
		!slices.Equal(options.Domains, []string{"cdn.cdnca.com", "other.cdnca.com"}) {
		t.Fatalf("options=%+v err=%v", options, err)
	}
	request := ChangeCNAMERequest{ID: item.ID, ExpectedRevision: before.Revision, Mode: "specified", Domain: "other.cdnca.com",
		Label: "shop", IdempotencyKey: "change-specified", RequestID: "change-specified"}
	changed, err := f.service.ChangeCNAME(t.Context(), f.owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if changed.Site.CNAME != before.CNAME || stringValue(changed.Site.CNAMEState) != "pending" ||
		changed.Site.Revision != before.Revision+1 || changed.Site.CNAMETaskID == nil ||
		changed.Site.Domain != before.Domain || !slices.Equal(changed.Site.Origins, before.Origins) {
		t.Fatalf("change lost working CNAME or changed unrelated fields: before=%+v after=%+v", before, changed.Site)
	}
	replayed, err := f.service.ChangeCNAME(t.Context(), f.owner, request)
	if err != nil || !replayed.Replayed || replayed.Site.CNAMETaskID == nil || *replayed.Site.CNAMETaskID != *changed.Site.CNAMETaskID ||
		replayed.Site.Revision != changed.Site.Revision {
		t.Fatalf("replay=%+v err=%v", replayed, err)
	}
	conflicting := request
	conflicting.Label = "another"
	if _, err := f.service.ChangeCNAME(t.Context(), f.owner, conflicting); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("different body with old key: %v", err)
	}
	stale := request
	stale.IdempotencyKey = "change-stale"
	if _, err := f.service.ChangeCNAME(t.Context(), f.owner, stale); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("stale version: %v", err)
	}
	if state, code := f.runIntent(t, *changed.Site.CNAMETaskID); state != "succeeded" {
		t.Fatalf("specified intent: %s/%s", state, code)
	}
	if hostname, _ := f.claimHostname(t, item.ID); hostname != "shop.other.cdnca.com" {
		t.Fatalf("selected hostname=%s", hostname)
	}
	f.completeAllocation(t, item.ID)
	settled, err := f.service.Get(t.Context(), f.owner, item.ID)
	if err != nil || settled.CNAME != "shop.other.cdnca.com" || stringValue(settled.CNAMEState) != "done" {
		t.Fatalf("settled cname=%s state=%v err=%v", settled.CNAME, settled.CNAMEState, err)
	}
	random, err := f.service.ChangeCNAME(t.Context(), f.owner, ChangeCNAMERequest{ID: item.ID, ExpectedRevision: settled.Revision,
		Mode: "random", Domain: "other.cdnca.com", IdempotencyKey: "change-random", RequestID: "change-random"})
	if err != nil || random.Site.CNAME != settled.CNAME {
		t.Fatalf("random preserved LKG: %+v err=%v", random, err)
	}
	if state, code := f.runIntent(t, *random.Site.CNAMETaskID); state != "succeeded" {
		t.Fatalf("random intent: %s/%s", state, code)
	}
	hostname, _ := f.claimHostname(t, item.ID)
	if hostname == settled.CNAME || !strings.HasSuffix(hostname, ".other.cdnca.com") {
		t.Fatalf("random hostname=%s", hostname)
	}
	f.completeAllocation(t, item.ID)
	var label *string
	if err := f.pool.QueryRow(t.Context(), `SELECT cname_custom_label FROM sites WHERE id=$1`, item.ID).Scan(&label); err != nil || label != nil {
		t.Fatalf("random label was not cleared: %v err=%v", label, err)
	}
}

func TestSiteCNAMEChangeRejectsUnavailableAndUnauthorized(t *testing.T) {
	f := newCNAMELabelFixture(t)
	addSiteCNAMEChangeZone(t, f, "retired.cdnca.com", "draft", true)
	addSiteCNAMEChangeZone(t, f, "failed.cdnca.com", "failed", false)
	item := f.createSite(t, "cname-change-guards.example.com")
	options, err := f.service.GetCNAMEOptions(t.Context(), f.owner, item.ID)
	if err != nil || !slices.Equal(options.Domains, []string{"cdn.cdnca.com"}) {
		t.Fatalf("filtered options=%+v err=%v", options, err)
	}
	request := ChangeCNAMERequest{ID: item.ID, ExpectedRevision: item.Revision, Mode: "specified", Domain: "retired.cdnca.com", Label: "guarded", IdempotencyKey: "change-guards", RequestID: "change-guards"}
	for _, domain := range []string{"retired.cdnca.com", "failed.cdnca.com", "invented.example.com"} {
		request.Domain = domain
		if _, err := f.service.ChangeCNAME(t.Context(), f.owner, request); !errors.Is(err, ErrCNAMEDomainUnavailable) {
			t.Fatalf("domain %s: %v", domain, err)
		}
	}
	request.Domain = "cdn.cdnca.com"
	request.Label = "www"
	if _, err := f.service.ChangeCNAME(t.Context(), f.owner, request); !errors.Is(err, cnameallocation.ErrLabelReserved) {
		t.Fatalf("reserved label: %v", err)
	}
	request.Label = "bad.label"
	if _, err := f.service.ChangeCNAME(t.Context(), f.owner, request); !errors.Is(err, cnameallocation.ErrLabelInvalid) {
		t.Fatalf("invalid label: %v", err)
	}
	request.Mode = "random"
	if _, err := f.service.ChangeCNAME(t.Context(), f.owner, request); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("random with label: %v", err)
	}
	request.Label = ""
	if _, err := f.pool.Exec(t.Context(), `DELETE FROM role_assignments WHERE user_id=$1 AND scope_id=$2`, f.owner.UserID, f.owner.ScopeID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.ChangeCNAME(t.Context(), f.owner, request); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("no DNS permission: %v", err)
	}
	foreign := f.owner
	foreign.ScopeID = uuid.New()
	if _, err := f.service.GetCNAMEOptions(t.Context(), foreign, item.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign options: %v", err)
	}
	after, err := f.service.Get(t.Context(), f.owner, item.ID)
	if err != nil || after.Revision != item.Revision || *after.CNAMETaskID != *item.CNAMETaskID {
		t.Fatalf("refusal changed site: %+v err=%v", after, err)
	}
}

func TestSiteCNAMEChangeLockedIsUnchanged(t *testing.T) {
	f := newCNAMELabelFixture(t)
	item := f.createSite(t, "locked-change.example.com")
	locked, err := f.service.Lock(t.Context(), f.admin(), LockRequest{ID: item.ID, ExpectedRevision: item.Revision,
		Reason: "test", IdempotencyKey: "lock-change", RequestID: "lock-change"})
	if err != nil {
		t.Fatal(err)
	}
	options, err := f.service.GetCNAMEOptions(t.Context(), f.owner, item.ID)
	if err != nil || options.AllowCustomLabel || options.FollowsPackage {
		t.Fatalf("locked options=%+v err=%v", options, err)
	}
	_, err = f.service.ChangeCNAME(t.Context(), f.owner, ChangeCNAMERequest{ID: item.ID, ExpectedRevision: locked.Site.Revision,
		Mode: "random", Domain: "cdn.cdnca.com", IdempotencyKey: "change-locked", RequestID: "change-locked"})
	if !errors.Is(err, ErrLocked) {
		t.Fatalf("locked change: %v", err)
	}
	after, err := f.service.Get(t.Context(), f.owner, item.ID)
	if err != nil || after.Revision != locked.Site.Revision || *after.CNAMETaskID != *item.CNAMETaskID {
		t.Fatalf("locked refusal changed site: %+v err=%v", after, err)
	}
}

func TestSiteCNAMEChangeConcurrentEditsAndTakenLabel(t *testing.T) {
	f := newCNAMELabelFixture(t)
	item := f.createSite(t, "concurrent-change.example.com")
	var group sync.WaitGroup
	errorsOut := make(chan error, 2)
	for _, label := range []string{"concurrent-a", "concurrent-b"} {
		group.Go(func() {
			_, err := f.service.ChangeCNAME(t.Context(), f.owner, ChangeCNAMERequest{ID: item.ID, ExpectedRevision: item.Revision,
				Mode: "specified", Domain: "cdn.cdnca.com", Label: label, IdempotencyKey: label, RequestID: label})
			errorsOut <- err
		})
	}
	group.Wait()
	close(errorsOut)
	succeeded, conflicted := 0, 0
	for err := range errorsOut {
		if err == nil {
			succeeded++
		} else if errors.Is(err, ErrRevisionConflict) {
			conflicted++
		} else {
			t.Fatalf("concurrent error: %v", err)
		}
	}
	if succeeded != 1 || conflicted != 1 {
		t.Fatalf("concurrent results success=%d conflict=%d", succeeded, conflicted)
	}
	var label string
	if err := f.pool.QueryRow(t.Context(), `SELECT cname_custom_label FROM sites WHERE id=$1`, item.ID).Scan(&label); err != nil {
		t.Fatal(err)
	}
	other := f.createSite(t, "taken-change.example.com")
	if _, err := f.service.ChangeCNAME(t.Context(), f.owner, ChangeCNAMERequest{ID: other.ID, ExpectedRevision: other.Revision,
		Mode: "specified", Domain: "cdn.cdnca.com", Label: label, IdempotencyKey: "change-taken", RequestID: "change-taken"}); !errors.Is(err, cnameallocation.ErrLabelTaken) {
		t.Fatalf("taken label: %v", err)
	}
}

func TestSiteCNAMEOptionsScopeAndCurrentAuthority(t *testing.T) {
	f := newCNAMELabelFixture(t)
	ctx := t.Context()
	item := f.createSite(t, "options-scope.example.com")
	addSiteCNAMEChangeZone(t, f, "blocked.example.com", "draft", false)
	if _, err := f.pool.Exec(ctx, `INSERT INTO platform_domain_blocklist(id,pattern,match_type,reason,created_by_user_id,updated_by_user_id,created_at,updated_at)
		VALUES($1,'blocked.example.com','root','',$2,$2,now(),now())`, uuid.New(), f.manager.UserID); err != nil {
		t.Fatal(err)
	}
	foreign := addonSiteInsertSubscriptionTenant(t, f.pool, "CNAME options other", "cname-options-other")
	for _, authority := range []struct {
		scopeID uuid.UUID
		userID  uuid.UUID
		name    string
		status  string
	}{{f.owner.ScopeID, f.owner.UserID, "disabled.example.com", "disabled"},
		{foreign.scopeID, foreign.userID, "foreign.example.com", "verified"}} {
		providerID := uuid.New()
		if _, err := f.pool.Exec(ctx, `INSERT INTO dns_providers(id,scope_id,name,provider_type,status,credential_key_id,credential_ciphertext,created_by_user_id,updated_by_user_id)
			SELECT $1,$2,$3,provider_type,$4,credential_key_id,credential_ciphertext,$5,$5
			FROM dns_providers WHERE scope_id=$6 LIMIT 1`, providerID, authority.scopeID, authority.name,
			authority.status, authority.userID, f.owner.ScopeID); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Exec(ctx, `INSERT INTO dns_zones(id,scope_id,provider_id,name,created_by_user_id,updated_by_user_id)
			VALUES($1,$2,$3,$4,$5,$5)`, uuid.New(), authority.scopeID, providerID, authority.name, authority.userID); err != nil {
			t.Fatal(err)
		}
	}
	options, err := f.service.GetCNAMEOptions(ctx, f.owner, item.ID)
	if err != nil || options.FollowsPackage || !options.AllowCustomLabel || !slices.Equal(options.Domains, []string{"cdn.cdnca.com"}) {
		t.Fatalf("scope/authority options=%+v err=%v", options, err)
	}
	request := ChangeCNAMERequest{ID: item.ID, ExpectedRevision: item.Revision, Mode: "random",
		IdempotencyKey: "authority-options", RequestID: "authority-options"}
	for _, domain := range []string{"blocked.example.com", "disabled.example.com", "foreign.example.com"} {
		request.Domain = domain
		if _, err := f.service.ChangeCNAME(ctx, f.owner, request); !errors.Is(err, ErrCNAMEDomainUnavailable) {
			t.Fatalf("unusable %s: %v", domain, err)
		}
	}
	request.Domain = "cdn.cdnca.com"
	changed, err := f.service.ChangeCNAME(ctx, f.owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE dns_zones SET allocation_disabled=true WHERE scope_id=$1`, f.owner.ScopeID); err != nil {
		t.Fatal(err)
	}
	replayed, err := f.service.ChangeCNAME(ctx, f.owner, request)
	if err != nil || !replayed.Replayed || replayed.Site.Revision != changed.Site.Revision ||
		*replayed.Site.CNAMETaskID != *changed.Site.CNAMETaskID {
		t.Fatalf("authority change lost stored receipt: %+v err=%v", replayed, err)
	}
}
