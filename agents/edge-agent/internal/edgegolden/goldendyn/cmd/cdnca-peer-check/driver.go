package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/cdnca/cdnca/agents/edge-agent/internal/edgegolden/goldendyn"
	"github.com/cdnca/cdnca/libs/edgeconfig/edgeskeleton"
)

// visitor requests (one connection per request unless keep)
var (
	plainClient = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	keepClient  = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 4}}
)

type reply struct {
	status int
	body   string
	took   time.Duration
}

func visit(client *http.Client, address, path string, headers map[string]string) reply {
	request, _ := http.NewRequest("GET", fmt.Sprintf("http://%s:%d%s", address, edge, path), nil)
	request.Host = host
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	began := time.Now()
	response, err := client.Do(request)
	if err != nil {
		return reply{status: -1, body: err.Error(), took: time.Since(began)}
	}
	defer response.Body.Close()
	content, _ := io.ReadAll(response.Body)
	return reply{status: response.StatusCode, body: string(content), took: time.Since(began)}
}

func control(address, path string) (string, error) {
	response, err := (&http.Client{Timeout: 180 * time.Second}).Post(fmt.Sprintf("http://%s:%d%s", address, controlPort, path), "text/plain", nil)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	content, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%d %s", response.StatusCode, content)
	}
	return string(content), nil
}

func startNode(name, address string, peer bool, key string) bool {
	on := "0"
	if peer {
		on = "1"
	}
	_, err := control(address, "/start?peer="+on+"&key="+key)
	check("start."+name, err == nil, "peer=%v key=%s %v", peer, key, err)
	return err == nil
}

// logLine is one node level access line (D12 dynamic routing telemetry).
type logLine struct {
	Path     string `json:"path"`
	ClientIP string `json:"client_ip"`
	Cache    string `json:"cache_status"`
	Status   int    `json:"status_code"`
	Upstream string `json:"upstream_addr"`
	Cdnca    struct {
		L2 bool `json:"l2"`
	} `json:"cdnca"`
}

func accessLog(address, prefix string) []logLine {
	raw, err := control(address, "/log?name=access")
	if err != nil {
		check("log.access", false, "%s %v", address, err)
	}
	var lines []logLine
	scanner := bufio.NewScanner(strings.NewReader(raw))
	scanner.Buffer(make([]byte, 1<<20), 1<<20)
	for scanner.Scan() {
		var line logLine
		if json.Unmarshal(scanner.Bytes(), &line) == nil && strings.HasPrefix(line.Path, prefix) {
			lines = append(lines, line)
		}
	}
	return lines
}

// checkErrors: no [error]/[crit]/[alert]/[emerg] in the node's error.log
// but the lines allowed (the fail phase's connects to the cut off node).
func checkErrors(tag, name, address string, allowed func(string) bool) {
	raw, err := control(address, "/log?name=error")
	if err != nil {
		check("errorlog."+tag+"."+name, false, "%v", err)
		return
	}
	var bad []string
	tolerated := 0
	for _, line := range strings.Split(raw, "\n") {
		if !strings.Contains(line, "[error]") && !strings.Contains(line, "[crit]") && !strings.Contains(line, "[alert]") && !strings.Contains(line, "[emerg]") {
			continue
		}
		if allowed != nil && allowed(line) {
			tolerated++
			continue
		}
		bad = append(bad, line)
	}
	sample := ""
	if len(bad) > 0 {
		sample = bad[0]
	}
	check("errorlog."+tag+"."+name, len(bad) == 0, "bad=%d tolerated=%d %s", len(bad), tolerated, sample)
}

func checkBothErrors(tag string) {
	checkErrors(tag, "A", *addrA, nil)
	checkErrors(tag, "B", *addrB, nil)
}

func paths(prefix string, count int) []string {
	list := make([]string, count)
	for index := range list {
		list[index] = fmt.Sprintf("%s%d", prefix, index)
	}
	return list
}

func percentile(samples []time.Duration, p float64) time.Duration {
	if len(samples) == 0 {
		return 0
	}
	sorted := slices.Clone(samples)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	index := int(p*float64(len(sorted))+0.5) - 1
	return sorted[max(0, min(index, len(sorted)-1))]
}

func ms(d time.Duration) string { return fmt.Sprintf("%.1fms", float64(d.Microseconds())/1000) }

// ready waits for the origin and the nodes' control servers.
func ready() bool {
	targets := []string{fmt.Sprintf("%s:%d", *addrO, originPort), fmt.Sprintf("%s:%d", *addrA, controlPort), fmt.Sprintf("%s:%d", *addrB, controlPort)}
	if *phase == "fail" {
		targets = targets[:2]
	}
	for _, target := range targets {
		deadline := time.Now().Add(60 * time.Second)
		for {
			connection, err := net.DialTimeout("tcp", target, time.Second)
			if err == nil {
				connection.Close()
				break
			}
			if time.Now().After(deadline) {
				check("ready", false, "%s: %v", target, err)
				return false
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	return true
}

func runDriver() {
	if !ready() {
		return
	}
	switch *phase {
	case "main":
		mainPhase()
	case "fail":
		failPhase()
	case "classify":
		classifyPhase()
	}
}

// renderCheck (ADR 0035 §11): without a ring the node's nginx.conf is the
// skeleton's without the feature: renderConf(nil) is goldendyn.Config, a
// ring the node serves no website of (PeerCacheFromRings nil) changes
// nothing, and none of the peer cache's dictionary, variable or configure
// entry is there; with a ring all three are.
func renderCheck() {
	root := filepath.Join(os.TempDir(), "peer-render")
	if err := os.MkdirAll(root, 0o755); err != nil {
		check("off.render", false, "%v", err)
		return
	}
	_, ports, keys, pool, err := renderInputs(*addrO)
	if err != nil {
		check("off.render", false, "%v", err)
		return
	}
	golden, err1 := goldendyn.Config(goldendyn.ConfigInput{Root: root, LuaRoot: *luaRoot, Ports: ports, Node: &edgeskeleton.Node{ID: nodeAID},
		IndexKeys: keys, Workers: *workers, Cache: pool, Telemetry: true})
	plain, err2 := renderConf(root, nodeAID, ports, keys, pool, nil)
	other := ring("good")
	other.SiteIDs = []string{"0f3a0000-0000-4000-8000-000000000999"}
	none := edgeskeleton.PeerCacheFromRings(nodeAID, []edgeskeleton.PeerRing{other}, map[string]bool{siteID: true})
	single := ring("good")
	single.Members = single.Members[:1]
	alone := edgeskeleton.PeerCacheFromRings(nodeAID, []edgeskeleton.PeerRing{single}, map[string]bool{siteID: true})
	with, err3 := renderConf(root, nodeAID, ports, keys, pool,
		edgeskeleton.PeerCacheFromRings(nodeAID, []edgeskeleton.PeerRing{ring("good")}, map[string]bool{siteID: true}))
	if err1 != nil || err2 != nil || err3 != nil {
		check("off.render", false, "%v %v %v", err1, err2, err3)
		return
	}
	markers := []string{edgeskeleton.PeerStateDictionary, edgeskeleton.PeerHopVariable, "peer_cache ="}
	var found, missing []string
	for _, marker := range markers {
		if bytes.Contains(plain, []byte(marker)) {
			found = append(found, marker)
		}
		if !bytes.Contains(with, []byte(marker)) {
			missing = append(missing, marker)
		}
	}
	check("off.render", bytes.Equal(golden, plain) && none == nil && alone == nil && len(found) == 0,
		"PeerCache=nil conf == goldendyn.Config (%d bytes): %v; ring without served site / one member -> nil: %v/%v; peer markers in off conf: %v",
		len(plain), bytes.Equal(golden, plain), none == nil, alone == nil, found)
	check("on.render", len(missing) == 0 && len(with) > len(plain), "ring conf has dictionary, variable and configure peer_cache (missing %v, +%d bytes)",
		missing, len(with)-len(plain))
}

// confMarkers: the running node's nginx.conf has the peer markers or not.
func confMarkers(tag, name, address string, want bool) {
	raw, err := control(address, "/log?name=conf")
	has := strings.Contains(raw, edgeskeleton.PeerStateDictionary) && strings.Contains(raw, "peer_cache =")
	none := !strings.Contains(raw, edgeskeleton.PeerStateDictionary) && !strings.Contains(raw, edgeskeleton.PeerHopVariable) && !strings.Contains(raw, "peer_cache")
	check("conf."+tag+"."+name, err == nil && (want && has || !want && none), "running nginx.conf peer markers present=%v", has)
}

func owner(entry *fetch) string {
	if entry == nil || len(entry.From) == 0 {
		return "?"
	}
	switch entry.From[0] {
	case *addrA:
		return "A"
	case *addrB:
		return "B"
	}
	return entry.From[0]
}

func mainPhase() {
	renderCheck()
	originReset()
	if !startNode("A", *addrA, true, "good") || !startNode("B", *addrB, true, "good") {
		return
	}
	confMarkers("on", "A", *addrA, true)
	confMarkers("on", "B", *addrB, true)

	// 2. owner forwarding: every object once to A, then once to B
	objects := paths("/obj/", 40)
	bad := 0
	for _, path := range objects {
		for _, address := range []string{*addrA, *addrB} {
			if r := visit(plainClient, address, path, nil); r.status != 200 || r.body != body(path) {
				bad++
				fmt.Printf("  %s via %s: %d %.80s\n", path, address, r.status, r.body)
			}
		}
	}
	stats := originStats("/obj/")
	total, once := 0, 0
	owners := map[string]string{}
	count := map[string]int{}
	for _, path := range objects {
		entry := stats[path]
		if entry != nil {
			total += entry.N
			if entry.N == 1 {
				once++
			}
		}
		owners[path] = owner(entry)
		count[owners[path]]++
	}
	check("owner.fetches", bad == 0 && total == len(objects) && once == len(objects) && count["A"] > 0 && count["B"] > 0,
		"U=%d objects, A then B: responses ok=%d/%d, origin fetches=%d (not 2U=%d), each once=%d, owners A=%d B=%d",
		len(objects), 2*len(objects)-bad, 2*len(objects), total, 2*len(objects), once, count["A"], count["B"])
	// the first round as each node logged it
	linesA, linesB := accessLog(*addrA, "/obj/"), accessLog(*addrB, "/obj/")
	wrong := 0
	for _, path := range objects {
		l1, ownerLines, ownerAddress := linesB, linesA, *addrA
		if owners[path] == "B" {
			l1, ownerLines, ownerAddress = linesA, linesB, *addrB
		}
		// the non-owner's visitor line went to the owner; the owner logged
		// a peer hop (l2) with the visitor's address
		viaOwner, hop := false, false
		for _, line := range l1 {
			if line.Path == path && !line.Cdnca.L2 && strings.Contains(line.Upstream, ownerAddress+":") {
				viaOwner = true
			}
		}
		for _, line := range ownerLines {
			if line.Path == path && line.Cdnca.L2 && line.ClientIP == *selfIP && line.Status == 200 {
				hop = true
			}
		}
		if !viaOwner || !hop {
			wrong++
			fmt.Printf("  %s owner %s: via owner %v, peer hop logged %v\n", path, owners[path], viaOwner, hop)
		}
	}
	check("owner.route", wrong == 0, "each non-owner's miss went to the owner (upstream=owner:8080), owner logged l2=true client_ip=visitor: wrong=%d", wrong)
	beforeA, beforeB := len(linesA), len(linesB)
	bad = 0
	for _, path := range objects {
		for _, address := range []string{*addrA, *addrB} {
			if r := visit(plainClient, address, path, nil); r.status != 200 || r.body != body(path) {
				bad++
			}
		}
	}
	after := originStats("/obj/")
	total = 0
	for _, entry := range after {
		total += entry.N
	}
	notLocal := 0
	for _, lines := range [][]logLine{accessLog(*addrA, "/obj/")[beforeA:], accessLog(*addrB, "/obj/")[beforeB:]} {
		for _, line := range lines {
			if line.Cdnca.L2 || line.Cache != "HIT" || line.Upstream != "" {
				notLocal++
				fmt.Printf("  second round line %+v\n", line)
			}
		}
	}
	check("owner.local_hit", bad == 0 && total == len(objects) && notLocal == 0,
		"second request on A and B: ok=%d/%d, origin fetches still %d, lines not a local HIT (peer hop or upstream)=%d",
		2*len(objects)-bad, 2*len(objects), total, notLocal)

	noForward()
	forged()
	probes()
	localOn, ownerHit := perfOn()
	checkBothErrors("on")

	if !startNode("A", *addrA, false, "good") || !startNode("B", *addrB, false, "good") {
		return
	}
	confMarkers("off", "A", *addrA, false)
	confMarkers("off", "B", *addrB, false)
	localOff, originMiss := perfOff(objects)
	check("perf.local_hit", percentile(localOn, .5) <= percentile(localOff, .5)*3/2+2*time.Millisecond,
		"local HIT on A, sequential keepalive (Mac emulation, reference only): peer on p50=%s p99=%s (n=%d), off p50=%s p99=%s (n=%d)",
		ms(percentile(localOn, .5)), ms(percentile(localOn, .99)), len(localOn), ms(percentile(localOff, .5)), ms(percentile(localOff, .99)), len(localOff))
	check("perf.owner_hit", len(ownerHit) > 0 &&
		percentile(ownerHit, .5) <= percentile(localOn, .5)+percentile(originMiss, .5)+5*time.Millisecond,
		"A miss -> owner B HIT p50=%s p99=%s (n=%d); reference: A miss -> origin (off) p50=%s p99=%s (n=%d)",
		ms(percentile(ownerHit, .5)), ms(percentile(ownerHit, .99)), len(ownerHit), ms(percentile(originMiss, .5)), ms(percentile(originMiss, .99)), len(originMiss))
	checkBothErrors("off")

	keyMismatch(objects, owners)
	checkBothErrors("badkey")
	// the fail phase starts from fresh nodes with the ring
	startNode("A", *addrA, true, "good")
	checkHops()
}

// noForward (ADR 0035 §3, §4): an owner never sends a peer hop to another
// member, even for a key whose owner (in its ring) is that member.
func noForward() {
	list := paths("/nofwd/", 20)
	bad := 0
	for _, path := range list {
		raw, err := control(*addrA, "/probe?to="+*addrB+"&path="+url.QueryEscape(path)+"&mark=good")
		var r probeReply
		_ = json.Unmarshal([]byte(raw), &r)
		if err != nil || r.Status != 200 || r.Body != body(path) {
			bad++
			fmt.Printf("  probe %s: %v %+v\n", path, err, r)
		}
	}
	firstFromB := 0
	first := originStats("/nofwd/")
	for _, path := range list {
		if owner(first[path]) == "B" {
			firstFromB++
		}
	}
	// the keys' owners: A fetches its own keys from the origin, B's from B
	for _, path := range list {
		visit(plainClient, *addrA, path, nil)
	}
	stats := originStats("/nofwd/")
	ownedByA := 0
	for _, path := range list {
		if entry := stats[path]; entry != nil && slices.Contains(entry.From, *addrA) {
			ownedByA++
		}
	}
	direct := 0
	for _, line := range accessLog(*addrB, "/nofwd/") {
		if line.Cdnca.L2 && strings.Contains(line.Upstream, *addrO+":") && !strings.Contains(line.Upstream, *addrA+":") && line.ClientIP == "198.51.100.7" {
			direct++
		}
	}
	check("noforward", bad == 0 && firstFromB == len(list) && ownedByA > 0 && direct == len(list),
		"signed peer hops A->B for %d keys (%d owned by A in the ring): served=%d, B fetched every one from the origin itself=%d, B log l2 upstream=origin only=%d",
		len(list), ownedByA, len(list)-bad, firstFromB, direct)
}

// forged (ADR 0035 §5): a visitor's mark, even one signed with the ring key,
// from an address that is no member is removed and the request is an
// ordinary visitor's (security, counters and log as any visitor; the node
// routes it to the key's owner like any visitor request).
func forged() {
	list := paths("/forged/", 12)
	marks := []string{"good", "1", "badsig"}
	bad := 0
	for index, path := range list {
		mark := markValue(marks[index%len(marks)], "good")
		if r := visit(plainClient, *addrB, path, map[string]string{"X-Cdnca-L2-Hop": mark, "X-Real-IP": "198.51.100.9"}); r.status != 200 || r.body != body(path) {
			bad++
			fmt.Printf("  forged %s: %d %.80s\n", path, r.status, r.body)
		}
	}
	visitor, peerLines := 0, 0
	for _, line := range accessLog(*addrB, "/forged/") {
		if line.Cdnca.L2 {
			peerLines++
		} else if line.ClientIP == *selfIP {
			visitor++
		}
	}
	routed := 0
	for _, entry := range originStats("/forged/") {
		if slices.Contains(entry.From, *addrA) {
			routed++
		}
	}
	check("auth.forged", bad == 0 && visitor == len(list) && peerLines == 0 && routed > 0,
		"visitor->B with X-Cdnca-L2-Hop (signed p1, \"1\", bad p1): 200=%d/%d, B logged as visitor (l2=false, client_ip=visitor not X-Real-IP)=%d, as peer hop=%d, routed on to owner A=%d",
		len(list)-bad, len(list), visitor, peerLines, routed)
}

// probes (ADR 0035 §5, §6): a member's request with a wrong signature, an
// expired one or another cache epoch is refused 503 with the reason.
func probes() {
	cases := []struct{ mark, path, refuse string }{
		{"badsig", "/probe/sig", "sig"}, {"old", "/probe/old", "sig"}, {"badepoch", "/probe/epoch", "epoch"}, {"good", "/probe/good", ""},
	}
	for _, c := range cases {
		raw, err := control(*addrA, "/probe?to="+*addrB+"&path="+url.QueryEscape(c.path)+"&mark="+c.mark)
		var r probeReply
		_ = json.Unmarshal([]byte(raw), &r)
		want := 503
		if c.refuse == "" {
			want = 200
		}
		check("auth.member."+c.mark, err == nil && r.Status == want && r.Refuse == c.refuse,
			"A->B mark=%s: status=%d X-Cdnca-Peer-Refuse=%q (want %d %q)", c.mark, r.Status, r.Refuse, want, c.refuse)
	}
	stats := originStats("/probe/")
	visitorLines := 0
	for _, line := range accessLog(*addrB, "/probe/") {
		if !line.Cdnca.L2 {
			visitorLines++
		}
	}
	check("auth.member.not_visitor", stats["/probe/sig"] == nil && stats["/probe/old"] == nil && stats["/probe/epoch"] == nil && visitorLines == 0,
		"refused hops never reached the origin, B logged none of the member's requests as a visitor's (l2=false lines=%d)", visitorLines)
}

// keyMismatch (ADR 0035 §5): A signs with another key (another scope
// release); B refuses with sig every time, A takes its own route, the
// visitor gets 200, and the refusals never trip the breaker (B refuses
// each of its keys: none skipped).
func keyMismatch(objects []string, owners map[string]string) {
	if !startNode("A", *addrA, true, "bad") || !startNode("B", *addrB, true, "good") {
		return
	}
	before := originStats("/obj/")
	bad := 0
	for _, path := range objects {
		if r := visit(plainClient, *addrA, path, nil); r.status != 200 || r.body != body(path) {
			bad++
		}
	}
	stats := originStats("/obj/")
	fromA, ownedByB := 0, 0
	for _, path := range objects {
		if owners[path] == "B" {
			ownedByB++
		}
		if entry, earlier := stats[path], before[path]; entry != nil && earlier != nil && entry.N == earlier.N+1 && entry.From[entry.N-1] == *addrA {
			fromA++
		}
	}
	refused := 0
	for _, line := range accessLog(*addrB, "/obj/") {
		if line.Cdnca.L2 && line.Status == 503 {
			refused++
		}
	}
	check("auth.keymismatch", bad == 0 && fromA == len(objects) && refused == ownedByB,
		"A with another ring key: visitor 200=%d/%d, A fetched every object from the origin=%d, B refused (503 l2 lines)=%d of %d B-owned (no breaker trip)",
		len(objects)-bad, len(objects), fromA, refused, ownedByB)
}

// checkHops: no origin request ever carried an X-Cdnca-L2-Hop.
func checkHops() {
	carried := 0
	for _, entry := range originStats("/") {
		carried += len(entry.Hop)
	}
	check("origin.no_mark", carried == 0, "origin requests with X-Cdnca-L2-Hop=%d", carried)
}

// perfOn: local HITs on A (the objects A holds), and A's misses served by
// the owner B's cache (one request per key: A then holds it).
func perfOn() (local, ownerHit []time.Duration) {
	objects := paths("/obj/", 40)
	for index := 0; index < 600; index++ {
		r := visit(keepClient, *addrA, objects[index%len(objects)], nil)
		if r.status == 200 && index >= 40 {
			local = append(local, r.took)
		}
	}
	list := paths("/perf/", 200)
	for _, path := range list {
		visit(keepClient, *addrB, path, nil)
	}
	stats := originStats("/perf/")
	for _, path := range list {
		if owner(stats[path]) != "B" {
			continue
		}
		if r := visit(keepClient, *addrA, path, nil); r.status == 200 && r.body == body(path) {
			ownerHit = append(ownerHit, r.took)
		}
	}
	return local, ownerHit
}

// perfOff: the same local HITs without the ring, and A's misses to the
// origin for reference.
func perfOff(objects []string) (local, originMiss []time.Duration) {
	for _, path := range objects {
		visit(keepClient, *addrA, path, nil)
	}
	for index := 0; index < 600; index++ {
		r := visit(keepClient, *addrA, objects[index%len(objects)], nil)
		if r.status == 200 && index >= 40 {
			local = append(local, r.took)
		}
	}
	for _, path := range paths("/perf2/", 100) {
		if r := visit(keepClient, *addrA, path, nil); r.status == 200 {
			originMiss = append(originMiss, r.took)
		}
	}
	return local, originMiss
}

// failRecord is one request of the fail phase, kept for classify.
type failRecord struct {
	Path   string        `json:"path"`
	Status int           `json:"status"`
	Took   time.Duration `json:"took"`
	At     time.Duration `json:"at"`
}

func toleratedConnect(line string) bool {
	return strings.Contains(line, *addrB+":") && strings.Contains(line, "while connecting to upstream")
}

// failPhase (ADR 0035 §8): B is cut off the network (no answer to a
// connect); A's requests of B's keys go to the origin after the connect
// timeout until the breaker marks B failed.
func failPhase() {
	time.Sleep(time.Second)
	var records []failRecord
	began := time.Now()
	bad := 0
	for _, path := range paths("/fail/", 40) {
		at := time.Since(began)
		r := visit(plainClient, *addrA, path, nil)
		if r.status != 200 || r.body != body(path) {
			bad++
		}
		records = append(records, failRecord{Path: path, Status: r.status, Took: r.took, At: at})
	}
	raw, _ := json.Marshal(records)
	_ = os.WriteFile(filepath.Join(*stateDir, "fail.json"), raw, 0o644)
	check("fail.served", bad == 0, "B unreachable: A answered %d/%d with the object", len(records)-bad, len(records))
	checkErrors("fail", "A", *addrA, toleratedConnect)
}

// classifyPhase: B is back; the keys B fetches from the origin itself are
// B's (A holds its own), which tells which fail phase requests were B's.
func classifyPhase() {
	raw, err := os.ReadFile(filepath.Join(*stateDir, "fail.json"))
	var records []failRecord
	if err != nil || json.Unmarshal(raw, &records) != nil || len(records) == 0 {
		check("fail.classify", false, "no fail phase records: %v", err)
		return
	}
	for _, record := range records {
		visit(plainClient, *addrB, record.Path, nil)
	}
	stats := originStats("/fail/")
	slowLimit := time.Duration(timeoutMS) * time.Millisecond * 8 / 10
	var firstB *failRecord
	var slow []failRecord
	ownedByB, slowA, lastSlow := 0, 0, -1
	var afterTrip []time.Duration
	for index := range records {
		record := records[index]
		entry := stats[record.Path]
		byB := entry != nil && slices.Contains(entry.From, *addrB)
		if record.Took >= slowLimit {
			slow = append(slow, record)
			lastSlow = index
			if !byB {
				slowA++
			}
		}
		if byB {
			ownedByB++
			if firstB == nil {
				firstB = &records[index]
			}
		}
	}
	for index := lastSlow + 1; index < len(records); index++ {
		if entry := stats[records[index].Path]; entry != nil && slices.Contains(entry.From, *addrB) {
			afterTrip = append(afterTrip, records[index].Took)
		}
	}
	var others []time.Duration
	for _, record := range records {
		if entry := stats[record.Path]; entry == nil || !slices.Contains(entry.From, *addrB) {
			others = append(others, record.Took)
		}
	}
	var slowText []string
	for _, record := range slow {
		slowText = append(slowText, fmt.Sprintf("%s@%s=%s", record.Path, ms(record.At), ms(record.Took)))
	}
	check("fail.first", firstB != nil && firstB.Took >= slowLimit && firstB.Took < time.Duration(timeoutMS)*time.Millisecond+1500*time.Millisecond,
		"first request of a B key took %s (connect timeout %dms, then origin)", func() string {
			if firstB == nil {
				return "-"
			}
			return ms(firstB.Took)
		}(), timeoutMS)
	window := time.Duration(0)
	if len(slow) > 0 {
		window = records[len(records)-1].At - slow[len(slow)-1].At
	}
	// the node's breaker (cdnca_peer_state, every worker): only the first B
	// keys wait (ADR 0035 §8: 2 failures mark B failed; at most one more
	// from workers racing), every later one goes straight to the origin
	leading := 0
	for _, record := range records {
		if entry := stats[record.Path]; entry != nil && slices.Contains(entry.From, *addrB) {
			if record.Took < slowLimit {
				break
			}
			leading++
		}
	}
	check("fail.breaker", slowA == 0 && len(slow) >= 1 && len(slow) <= 3 && leading == len(slow) && len(afterTrip) >= 3 && percentile(afterTrip, 1) < slowLimit && window < 10*time.Second,
		"B keys=%d of %d; waited (>=%s): %d, all leading=%v %v; later B keys n=%d max=%s p50=%s within %s of the last wait; A keys p50=%s, waited=%d",
		ownedByB, len(records), ms(slowLimit), len(slow), leading == len(slow), slowText, len(afterTrip), ms(percentile(afterTrip, 1)), ms(percentile(afterTrip, .5)), ms(window),
		ms(percentile(others, .5)), slowA)
	checkErrors("classify", "A", *addrA, toleratedConnect)
	checkErrors("classify", "B", *addrB, nil)
}
