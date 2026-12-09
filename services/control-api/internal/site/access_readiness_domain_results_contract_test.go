package site

import (
	"os"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestSiteAccessReadinessDomainResultsOpenAPI(t *testing.T) {
	raw, err := os.ReadFile("../../../../api/openapi/v1/sites.yaml")
	if err != nil {
		t.Fatal(err)
	}
	type schema struct {
		Type       any                `yaml:"type"`
		Ref        string             `yaml:"$ref"`
		Required   []string           `yaml:"required"`
		Properties map[string]*schema `yaml:"properties"`
		Items      *schema            `yaml:"items"`
	}
	var document struct {
		Components struct {
			Schemas map[string]schema `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	check := document.Components.Schemas["SiteAccessCheck"]
	results := check.Properties["domain_results"]
	if results == nil || results.Type != "array" || results.Items == nil ||
		results.Items.Ref != "#/components/schemas/SiteDNSDomainResult" || slices.Contains(check.Required, "domain_results") {
		t.Fatalf("domain_results must be an optional array of SiteDNSDomainResult: %+v", results)
	}
	result := document.Components.Schemas["SiteDNSDomainResult"]
	if !slices.Equal(result.Required, []string{"domain"}) || result.Properties["domain"] == nil ||
		result.Properties["domain"].Type != "string" || result.Properties["code"] == nil ||
		result.Properties["code"].Type != "string" || result.Properties["observed"] == nil ||
		result.Properties["observed"].Type != "array" {
		t.Fatalf("domain result must require domain and allow optional code/observed: %+v", result)
	}
}
