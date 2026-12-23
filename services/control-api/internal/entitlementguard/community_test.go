package entitlementguard

import (
	"slices"
	"testing"
	"time"

	"github.com/cdnca/cdnca/libs/entitlement"
)

func TestCommunityModulesExcludeCommercial(t *testing.T) {
	codes := communityModuleCodes()
	want := []string{"module.icp", "module.ipintel.dnspup", "module.mail.aliyun", "module.mail.sendgrid",
		"module.probe.dnspup", "module.sms.aliyun", "module.sms.submail"}
	if !slices.Equal(codes, want) {
		t.Fatalf("unexpected built-in grants: %v", codes)
	}
	features := communityFeatures()
	for _, code := range want {
		if _, ok := entitlement.LookupModule(code); !ok {
			t.Fatalf("missing built-in catalog entry %s", code)
		}
	}
	for _, item := range entitlement.ModuleCatalog() {
		allowed := slices.Contains(want, item.Code)
		if communityGrants(item.Code) != allowed || features[item.Code] != allowed {
			t.Fatalf("inconsistent grant for %s", item.Code)
		}
	}
	for _, code := range []string{"module.ai_gateway", "module.cfopt", "module.sdkshield", "module.new",
		"module.", "module.invalid code", "pack.", "theme.", "theme.test"} {
		if communityGrants(code) || features[code] {
			t.Fatalf("unexpected default grant for %q", code)
		}
	}
	// One controller's disabled modules must not mutate another's defaults.
	codes[0] = "module.new"
	if !slices.Equal(communityModuleCodes(), want) || communityGrants("module.new") {
		t.Fatal("caller mutated shared community defaults")
	}
	if !communityGrants(FeatureSitesManage) || !communityGrants(FeatureNodesManage) || !features[FeatureSitesManage] {
		t.Fatal("missing base capabilities")
	}
}

// Edge and ACME publication accept a decision only with a lease serial and
// outside grace: the built-in community entitlement must satisfy both.
func TestCommunityDecisionLooksLikeAValidLease(t *testing.T) {
	now := time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC)
	guard := NewGuard(nil, func() time.Time { return now }, nil)
	decision, err := guard.communityFeatureDecision(t.Context(), nil, FeatureCheck{Feature: FeatureSitesManage})
	if err != nil {
		t.Fatal(err)
	}
	if decision.LeaseSerial != CommunityLeaseSerial || !decision.EvaluatedAt.Equal(now) ||
		!decision.EvaluatedAt.Before(decision.ExpiresAt) || decision.NotBefore.After(now) {
		t.Fatalf("community decision = %+v", decision)
	}
}
