package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/cdnca/cdnca/agents/edge-agent/internal/dyncache"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/edgegolden/goldendyn"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/siteindex"
	"github.com/cdnca/cdnca/libs/edgeconfig"
	"github.com/cdnca/cdnca/libs/edgeconfig/edgecache"
	"github.com/cdnca/cdnca/libs/edgeconfig/edgesite"
	"github.com/cdnca/cdnca/libs/edgeconfig/edgeskeleton"
	"github.com/cdnca/cdnca/libs/edgeconfig/siteobject"
)

const siteID = "0f3a0000-0000-4000-8000-000000000101"

// testSite: one HTTP listener on the edge port, one origin pool, the cache
// following the origin (both nodes serve the same object).
func testSite(origin string) edgesite.Site {
	site := edgesite.Site{
		Schema: edgesite.Schema, ConfigurationScopeID: scope, TenantID: tenant, SiteID: siteID, Revision: 1,
		Hosts:     edgesite.Hosts{Primary: host, Aliases: []string{}},
		Listeners: []edgesite.Listener{{Port: edge, AddressFamily: edgesite.FamilyIPv4}},
		Origin: edgesite.Origin{DefaultPoolID: "primary", Routes: []edgesite.Route{}, Auth: []edgesite.OriginAuth{},
			Pools: []edgesite.Pool{{ID: "primary", Kind: edgesite.PoolOrigin, Algorithm: "round_robin",
				Endpoints: []edgesite.Endpoint{{ID: "o", Scheme: "http", Host: origin, Port: originPort, Weight: 1}},
				Retry:     edgesite.Retry{Methods: []string{"GET", "HEAD"}, MaxAttempts: 1, ConnectTimeoutMS: 2000, ReadTimeoutMS: 5000, TotalBudgetMS: 10000}}}},
		Security: edgesite.Security{Rules: edgesite.RulePlan{HeaderOverflow: edgesite.HeaderOverflowNoMatch, Policies: []edgesite.RulePolicy{}},
			CC: []edgesite.CCBinding{}},
		Errors: []edgesite.ErrorPage{},
		// the node level access log (D12): which node served, cache status,
		// upstream, peer hop (cdnca.l2)
		Telemetry: &edgesite.Telemetry{Capture: siteobject.TelemetryCapture{Methods: []string{}, URIPrefixes: []string{},
			RequestHeaderAllowlist: []string{}, ResponseHeaderAllowlist: []string{}, RequestBodyFieldAllowlist: []string{},
			ResponseBodyFieldAllowlist: []string{}}},
	}
	document := edgeconfig.CachePolicyDocument{Revision: 1, Mode: edgeconfig.CacheFollowOrigin, Rules: []edgeconfig.CacheRuleDocument{},
		QueryMode: edgeconfig.CacheQueryPreserve, QueryNames: []string{}, VaryHeaders: []string{}, DiskQuotaBytes: 64 << 20}
	cache := &edgesite.Cache{KeyPrefix: edgesite.CacheKeyPrefix(tenant, siteID), Domain: host, KeyByHost: true, Policy: document}
	cache.Generation, _ = edgesite.CacheGeneration(*cache)
	site.Cache = cache
	return site
}

// cacheEpoch is cdnca_peer's epoch of the site: crc32 of
// <key_prefix>|<generation>|<purge generation> (no purge: 0).
func cacheEpoch(site edgesite.Site) string {
	return fmt.Sprintf("%08x", crc32.ChecksumIEEE([]byte(site.Cache.KeyPrefix+"|"+site.Cache.Generation+"|0")))
}

// contentKey is the scope's site object content key; "bad" is another
// scope release's (the ring key then differs from the other node's).
func contentKey(tag string) []byte {
	return bytes.Repeat([]byte(tag[:1]), 32)
}

// ring: the line group's ring as the agent builds it (gatewayclient
// peerRings: the key derived from the content key, members by node ID).
func ring(keyTag string) edgeskeleton.PeerRing {
	return edgeskeleton.PeerRing{ID: ringID, ScopeID: scope, ConnectTimeoutMS: timeoutMS,
		Key: siteobject.PeerCacheRingKey(contentKey(keyTag), ringID),
		Members: []siteobject.PeerCacheMember{
			{NodeID: nodeAID, Address: *addrA, Sources: []string{*addrA}, Weight: 1},
			{NodeID: nodeBID, Address: *addrB, Sources: []string{*addrB}, Weight: 1}},
		SiteIDs: []string{siteID}}
}

// sign is cdnca_peer's signature: base64url(HMAC-SHA1(ring key, ts|host|epoch)).
func sign(key []byte, ts, epoch string) string {
	mac := hmac.New(sha1.New, key)
	mac.Write([]byte(ts + "|" + host + "|" + epoch))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// renderConf is the node's nginx.conf: goldendyn.Config (the golden's node
// skeleton, which writes the placeholder certificate and directories), and
// with a peer cache the same skeleton input with Input.PeerCache
// (goldendyn.ConfigInput has no such field; renderConf(nil) == Config is
// checked by the driver).
func renderConf(root, nodeID string, ports []edgesite.PortProfile, keys int, pool edgecache.Pool, peer *edgeskeleton.PeerCache) ([]byte, error) {
	node := edgeskeleton.Node{ID: nodeID}
	conf, err := goldendyn.Config(goldendyn.ConfigInput{Root: root, LuaRoot: *luaRoot, Ports: ports, Node: &node, IndexKeys: keys,
		Workers: *workers, Cache: pool, Telemetry: true})
	if err != nil {
		return nil, err
	}
	if peer == nil {
		return conf, nil
	}
	certificate, key := filepath.Join(root, "placeholder.crt"), filepath.Join(root, "placeholder.key")
	conf, err = edgeskeleton.Render(edgeskeleton.Input{Ports: ports, IndexKeys: keys, Node: node, Cache: pool, Telemetry: true,
		ACMEOverlayRoot: root, PeerCache: peer,
		Paths: edgeskeleton.Paths{SharedRoot: filepath.Join(root, goldendyn.SharedDirectory), LuaRoot: *luaRoot, StateRoot: root,
			PlaceholderCertificate: certificate, PlaceholderKey: key, OriginTrustPlaceholder: certificate}})
	if err != nil {
		return nil, err
	}
	if *workers > 0 {
		conf = bytes.Replace(conf, []byte("worker_processes auto;\n"), []byte("worker_processes "+strconv.Itoa(*workers)+";\n"), 1)
	}
	return conf, nil
}

func renderInputs(origin string) ([]edgesite.Site, []edgesite.PortProfile, int, edgecache.Pool, error) {
	sites := []edgesite.Site{testSite(origin)}
	ports, err := edgesite.PortProfiles(sites)
	if err != nil {
		return nil, nil, 0, edgecache.Pool{}, err
	}
	pool, err := edgecache.PlanPool(edgecache.PoolInput{MaxBytes: 256 << 20})
	return sites, ports, len(sites[0].IndexEntries()), pool, err
}

type node struct{ root string }

func (n *node) openresty(args ...string) error {
	output, err := exec.Command("openresty", append([]string{"-p", n.root + "/", "-c", "nginx.conf"}, args...)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("openresty %v: %v %s", args, err, output)
	}
	return nil
}

func (n *node) stop() { _ = n.openresty("-s", "stop"); time.Sleep(300 * time.Millisecond) }

// start renders the node (with the ring when peer), runs openresty and
// activates the site object as the agent does.
func start(root string, peer bool, keyTag string) error {
	n := &node{root: root}
	_ = n.openresty("-s", "stop")
	time.Sleep(300 * time.Millisecond)
	_ = os.RemoveAll(root)
	for _, dir := range []string{"logs", "run", "site-index", "site-objects", "temp", "shared/cache"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o777); err != nil {
			return err
		}
	}
	_ = os.Chmod(filepath.Join(root, "shared", "cache"), 0o777)
	sites, ports, keys, pool, err := renderInputs(*addrO)
	if err != nil {
		return err
	}
	var cache *edgeskeleton.PeerCache
	if peer {
		cache = edgeskeleton.PeerCacheFromRings(*nodeID, []edgeskeleton.PeerRing{ring(keyTag)}, map[string]bool{siteID: true})
		if cache == nil {
			return fmt.Errorf("PeerCacheFromRings: nil")
		}
	}
	conf, err := renderConf(root, *nodeID, ports, keys, pool, cache)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(root, "nginx.conf"), conf, 0o644); err != nil {
		return err
	}
	if err := n.openresty(); err != nil {
		return err
	}
	gid := -1
	if group, err := user.LookupGroup("nobody"); err == nil {
		gid, _ = strconv.Atoi(group.Gid)
	}
	control := siteindex.NewControl(filepath.Join(root, "run", "cdnca-site-admin.sock"))
	activator := &siteindex.Activator{Control: control,
		Files:   siteindex.Files{Root: filepath.Join(root, "site-index"), Access: siteindex.Access{GID: gid}},
		Objects: siteindex.ObjectDir{Root: filepath.Join(root, "site-objects"), Access: siteindex.Access{GID: gid}}}
	ctx := context.Background()
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if _, err := control.Status(ctx); err == nil {
			break
		} else if time.Now().After(deadline) {
			return err
		}
	}
	objects := make([]siteindex.Object, 0, len(sites))
	for _, s := range sites {
		raw, err := edgesite.Encode(s)
		if err != nil {
			return err
		}
		object, err := siteindex.DecodeObject(edgesite.Digest(raw), raw)
		if err != nil {
			return err
		}
		objects = append(objects, object)
	}
	activation, err := activator.Activate(ctx, objects)
	if err != nil {
		return err
	}
	if err := activator.WaitGeneration(ctx, activation.Generation); err != nil {
		return err
	}
	unix := dyncache.UnixControl{Socket: filepath.Join(root, "run", "cdnca-site-admin.sock")}
	generations := &dyncache.Generations{Path: filepath.Join(root, "generations.json"), Control: unix}
	return generations.Sync(ctx)
}

// probeReply is a request a node sent from its own address to another.
type probeReply struct {
	Status int    `json:"status"`
	Refuse string `json:"refuse"`
	Body   string `json:"body"`
}

// markValue is an X-Cdnca-L2-Hop value built with a ring key: good, old
// (outside the window), badsig, badepoch (signed, another cache epoch).
func markValue(mark, keyTag string) string {
	key := siteobject.PeerCacheRingKey(contentKey(keyTag), ringID)
	epoch := cacheEpoch(testSite(*addrO))
	now := time.Now().Unix()
	ts := strconv.FormatInt(now, 10)
	switch mark {
	case "good":
		return "p1." + ts + "." + epoch + "." + sign(key, ts, epoch)
	case "old":
		old := strconv.FormatInt(now-300, 10)
		return "p1." + old + "." + epoch + "." + sign(key, old, epoch)
	case "badsig":
		return "p1." + ts + "." + epoch + "." + sign([]byte("not the ring key"), ts, epoch)
	case "badepoch":
		return "p1." + ts + ".deadbeef." + sign(key, ts, "deadbeef")
	}
	return mark
}

// probe sends GET path from this node's address to the node at target
// with a mark built with this node's ring key.
func probe(target, path, mark, keyTag string) probeReply {
	request, _ := http.NewRequest("GET", fmt.Sprintf("http://%s:%d%s", target, edge, path), nil)
	request.Host = host
	request.Header.Set("X-Cdnca-L2-Hop", markValue(mark, keyTag))
	request.Header.Set("X-Real-IP", "198.51.100.7")
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	response, err := client.Do(request)
	if err != nil {
		return probeReply{Status: -1, Body: err.Error()}
	}
	defer response.Body.Close()
	content, _ := io.ReadAll(response.Body)
	return probeReply{Status: response.StatusCode, Refuse: response.Header.Get("X-Cdnca-Peer-Refuse"), Body: string(content)}
}

// runNode serves the control API of one node (driver's calls only).
func runNode() {
	const root = "/var/tmp/peer-node"
	var mu sync.Mutex
	keyTag := "good"
	logs := map[string]string{
		"error":  filepath.Join(root, goldendyn.SharedDirectory, "error.log"),
		"access": filepath.Join(root, goldendyn.SharedDirectory, filepath.FromSlash(edgeconfig.DynamicRoutingTelemetryDir), "access.jsonl"),
		"conf":   filepath.Join(root, "nginx.conf"),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		keyTag = r.URL.Query().Get("key")
		if keyTag == "" {
			keyTag = "good"
		}
		if err := start(root, r.URL.Query().Get("peer") == "1", keyTag); err != nil {
			raw, _ := os.ReadFile(logs["error"])
			http.Error(w, err.Error()+"\nerror.log:\n"+string(raw), http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("/log", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := os.ReadFile(logs[r.URL.Query().Get("name")])
		_, _ = w.Write(raw)
	})
	mux.HandleFunc("/probe", func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		mu.Lock()
		tag := keyTag
		mu.Unlock()
		raw, _ := json.Marshal(probe(query.Get("to"), query.Get("path"), query.Get("mark"), tag))
		_, _ = w.Write(raw)
	})
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", controlPort))
	if err != nil {
		fmt.Println("FAIL node control", err)
		failures++
		return
	}
	err = http.Serve(listener, mux)
	fmt.Println("FAIL node control", err)
	failures++
}
