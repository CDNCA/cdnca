package dnsacme

import (
	"encoding/json"
	"testing"
)

// Providers without identifier fields (e.g. Cloudflare token-only) store an
// empty identifiers map, which omitempty drops from the document JSON. After
// a reload the map is nil and must normalize back to {} so the API never
// returns "identifiers": null (the console dereferences it and crashes).
func TestPlatformDocumentNormalizeAccountIdentifiers(t *testing.T) {
	raw := []byte(`{"accounts":[{"id":"01a27e35-9d54-76bd-a681-6df02fb65cac","name":"cf","provider_type":"cloudflare"}]}`)
	var doc platformDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc.normalize()
	if doc.Accounts[0].Identifiers == nil {
		t.Fatal("account identifiers still nil after normalize")
	}
	encoded, err := json.Marshal(PlatformConfig{Identifiers: doc.Accounts[0].Identifiers})
	if err != nil {
		t.Fatal(err)
	}
	var view map[string]any
	if err := json.Unmarshal(encoded, &view); err != nil {
		t.Fatal(err)
	}
	if _, ok := view["identifiers"].(map[string]any); !ok {
		t.Fatalf("identifiers encoded as %s, want object", encoded)
	}
}
