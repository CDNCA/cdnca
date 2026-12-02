package edgeskeleton

import (
	"bytes"
	"fmt"

	"github.com/cdnca/cdnca/libs/edgeconfig/edgesite"
)

// gRPC 回源 (SITE_ORIGIN_GRPC). location / proxies with
// proxy_pass (HTTP/1.x to the origin); a site whose pool reaches the origin
// over grpc/grpcs is moved by cdnca_dynroute (cdnca_origin.access returns
// the location) to one of these named locations, which pass the call with
// grpc_pass through the same balancer (cdnca_dynamic: endpoint, retries,
// keepalive key). gRPC arrives over HTTP/2, which the node serves on TLS
// ports, so only TLS servers render them, and only when a site the node
// composes has a gRPC origin: without one the configuration is unchanged.
//
// grpc_pass has no Lua certificate verification hook (proxy_ssl_verify_by_lua
// is the proxy module's): grpcs verifies against the node's CA store, or not
// at all for trust anchor "none". $cdnca_origin_grpc marks the pass so the
// access phase in here does not move the request again.
const (
	GRPCLocation         = "@cdnca_grpc"
	GRPCNoVerifyLocation = "@cdnca_grpc_noverify"
	GRPCPassVariable     = "cdnca_origin_grpc"
)

// GRPCFromSites: a site the node composes reaches an origin over gRPC.
func GRPCFromSites(sites []edgesite.Site) bool {
	for _, site := range sites {
		if site.Origin.UsesGRPC() {
			return true
		}
	}
	return false
}

func writeGRPCLocations(output *bytes.Buffer, input Input) {
	for _, location := range []struct {
		name   string
		verify bool
	}{{GRPCLocation, true}, {GRPCNoVerifyLocation, false}} {
		fmt.Fprintf(output, "    location %s {\n      set $%s 1;\n", location.name, GRPCPassVariable)
		output.WriteString("      grpc_set_header Host $cdnca_origin_host;\n" +
			"      grpc_set_header X-Forwarded-For $cdnca_origin_xff;\n" +
			"      grpc_set_header X-Real-IP $cdnca_origin_real_ip;\n" +
			"      grpc_set_header X-Forwarded-Proto $cdnca_origin_proto;\n" +
			"      grpc_ssl_server_name on;\n      grpc_ssl_name $cdnca_origin_sni;\n")
		if location.verify {
			fmt.Fprintf(output, "      grpc_ssl_verify on;\n      grpc_ssl_trusted_certificate %s;\n",
				quote(systemCABundle(input.Node)))
		} else {
			output.WriteString("      grpc_ssl_verify off;\n")
		}
		fmt.Fprintf(output, "      grpc_pass $cdnca_origin_scheme://%s;\n    }\n", Upstream)
	}
}
