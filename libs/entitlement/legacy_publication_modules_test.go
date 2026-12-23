package entitlement

import "testing"

// The commercial lease compatibility grants are not community catalog entries.
func TestCommunityCatalogExcludesLegacyPublicationModules(t *testing.T) {
	for _, code := range []string{"module.doh", "module.rum", "module.content_rewrite"} {
		if _, ok := LookupModule(code); ok {
			t.Errorf("unexpected legacy publication module %s", code)
		}
	}
}
