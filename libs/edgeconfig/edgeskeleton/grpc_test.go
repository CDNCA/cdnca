package edgeskeleton

import (
	"strings"
	"testing"
)

// gRPC 回源: the pass locations exist on TLS servers only when a site
// has a gRPC origin; without one the configuration is unchanged.
func TestGRPCLocationsOnlyWithGRPCSite(t *testing.T) {
	without := render(t, testInput())
	if strings.Contains(without, GRPCLocation) || strings.Contains(without, "grpc_pass") {
		t.Fatal("gRPC locations rendered without a gRPC site")
	}
	input := testInput()
	input.GRPC = true
	with := render(t, input)
	if got := strings.Count(with, "location "+GRPCLocation+" {"); got != 2 { // ports 8443 and 443
		t.Fatalf("gRPC location on %d servers, want the 2 TLS ones", got)
	}
	if strings.Count(with, "location "+GRPCNoVerifyLocation+" {") != 2 ||
		!strings.Contains(with, "grpc_pass $cdnca_origin_scheme://"+Upstream+";") ||
		!strings.Contains(with, "set $"+GRPCPassVariable+" 1;") || !strings.Contains(with, "grpc_ssl_verify off;") {
		t.Fatal("gRPC locations incomplete")
	}
}
