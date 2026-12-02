// Command cdnca-peer-check is the real OpenResty multi node acceptance of the
// node peer cache (ADR 0035, PEER_CACHE v1). tests/peer-cache/run.sh
// starts it in the node runtime image on one docker network, one address per
// container (the owner checks the peer's TCP source address):
//   - origin: an HTTP origin counting every path's fetches and the address
//     each came from (GET /__stats, POST /__reset);
//   - node: one OpenResty node rendered by the production skeleton
//     (edgeskeleton.Render, Input.PeerCache from edgeskeleton.PeerCacheFromRings)
//     and activated through the node index socket, driven by a control server
//     (restart with or without the ring, logs, nginx.conf, probes sent from
//     the node's own address);
//   - driver: the checks, in phases (main, fail after the script cut node B
//     off the network, classify after it reconnected B). Every phase prints
//     PASS/FAIL lines and failures=N.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

var (
	role     = flag.String("role", "", "origin, node or driver")
	luaRoot  = flag.String("lua", "/usr/local/share/cdnca", "node Lua tree")
	workers  = flag.Int("workers", 2, "worker_processes")
	nodeID   = flag.String("id", "", "node: this node's ID")
	addrA    = flag.String("a", "", "node A address")
	addrB    = flag.String("b", "", "node B address")
	addrO    = flag.String("origin", "", "origin address")
	selfIP   = flag.String("self", "", "driver: its own address (the visitor's)")
	phase    = flag.String("phase", "main", "driver: main, fail or classify")
	stateDir = flag.String("state", "/state", "driver: state kept across phases")
)

const (
	edge        = 8080
	originPort  = 19921
	controlPort = 19990
	host        = "peer.example.test"
	scope       = "0f3a0000-0000-4000-8000-000000000001"
	tenant      = "0f3a0000-0000-4000-8000-000000000002"
	ringID      = "0f3a0000-0000-4000-8000-0000000000c1"
	nodeAID     = "0f3a0000-0000-4000-8000-0000000000a1"
	nodeBID     = "0f3a0000-0000-4000-8000-0000000000b2"
	timeoutMS   = 300
)

var failures int

func check(id string, ok bool, format string, args ...any) {
	status := "PASS"
	if !ok {
		status = "FAIL"
		failures++
	}
	fmt.Printf("%s %s %s\n", status, id, fmt.Sprintf(format, args...))
}

func main() {
	flag.Parse()
	switch *role {
	case "origin":
		runOrigin()
	case "node":
		runNode()
	case "driver":
		runDriver()
	default:
		fmt.Println("FAIL usage: -role origin|node|driver")
		os.Exit(2)
	}
	fmt.Printf("failures=%d\n", failures)
	if failures != 0 {
		os.Exit(1)
	}
}

// body is the origin's answer for a path (a few KiB, the path in it).
func body(path string) string {
	return "obj:" + path + "\n" + strings.Repeat("0123456789abcdef", 256)
}
