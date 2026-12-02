package edgesite

import (
	"errors"
	"strings"
	"testing"
)

func grpcSite(scheme, trust string) Site {
	site := minimalSite()
	site.Listeners = []Listener{{Port: 443, AddressFamily: FamilyIPv4, HTTP2: true,
		TLS: &TLS{CertificateVersionID: testSite, Protocols: []string{"TLSv1.2", "TLSv1.3"}}}}
	endpoint := &site.Origin.Pools[0].Endpoints[0]
	endpoint.Scheme, endpoint.Port = scheme, 50051
	if scheme == "grpcs" {
		endpoint.TrustAnchor = trust
	}
	return site
}

func TestValidateSiteGRPC(t *testing.T) {
	for name, site := range map[string]Site{
		"grpc": grpcSite("grpc", ""), "grpcs system": grpcSite("grpcs", "system"), "grpcs none": grpcSite("grpcs", TrustNone),
	} {
		if err := validateSiteGRPC(site); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	noHTTP2 := grpcSite("grpc", "")
	noHTTP2.Listeners[0].HTTP2 = false
	customCA := grpcSite("grpcs", "sha256:"+strings.Repeat("ab", 32))
	mixed := grpcSite("grpc", "")
	mixed.Origin.Pools[0].Endpoints = append(mixed.Origin.Pools[0].Endpoints,
		Endpoint{ID: "origin-1", Scheme: "http", Host: "192.0.2.2", Port: 80, Weight: 1})
	redirect := grpcSite("grpc", "")
	redirect.Origin.FollowRedirect = &FollowRedirect{MaxHops: 1}
	for name, site := range map[string]Site{"no http2": noHTTP2, "custom ca": customCA, "mixed": mixed, "redirect": redirect} {
		if err := validateSiteGRPC(site); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v, want ErrInvalid", name, err)
		}
	}
	if err := validateSiteGRPC(minimalSite()); err != nil {
		t.Fatalf("a site without gRPC: %v", err)
	}
}

// A gRPC connection (HTTP/2, grpc_pass) is never reused by proxy_pass.
func TestKeepaliveKeyGRPC(t *testing.T) {
	keys := map[string]bool{}
	for _, endpoint := range []Endpoint{
		{Scheme: "http"}, {Scheme: "grpc"},
		{Scheme: "https", SNI: "o.test", TrustAnchor: "system"}, {Scheme: "grpcs", SNI: "o.test", TrustAnchor: "system"},
	} {
		keys[KeepaliveKey(endpoint, nil)] = true
	}
	if len(keys) != 4 {
		t.Fatalf("keys collide: %v", keys)
	}
}
