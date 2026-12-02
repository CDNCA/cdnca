package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cdnca/cdnca/agents/edge-agent/internal/edgegolden"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/edgegolden/goldendyn"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/originauth"
	"github.com/cdnca/cdnca/libs/edgeconfig/edgesite"
	"github.com/cdnca/cdnca/libs/edgeconfig/edgeskeleton"
)

// object storage origins, as the control plane publishes them
// (site/origin_object_storage.go, originstorage/signer.go): one HTTPS
// endpoint on 443 named by the bucket's virtual-hosted domain, trust
// "system", Host the origin's name, and an origin.auth binding whose secret
// object the agent's originauth.SecretObjectDir writes. The node resolves
// the bucket domain through its configured resolvers (cdnca_origin does not
// read /etc/hosts): a DNS server on 127.0.0.53 answers 127.0.0.1, where a
// TLS origin with a certificate of the run's "origin" CA (the node's system
// CA bundle) recomputes each provider's signature with the same key.

const (
	bucketS3  = "extrasbkt.s3.us-east-1.amazonaws.com"
	bucketBad = "extrasbad.s3.us-east-1.amazonaws.com"
	bucketOSS = "extrasbkt.oss-cn-hangzhou.aliyuncs.com"
	bucketCOS = "extrasbkt-1250000000.cos.ap-guangzhou.myqcloud.com"
	resolver  = "127.0.0.53"
)

type bucket struct {
	host, provider, algorithm, bucket, region, service string
	rule, accessKey, nodeSecret, originSecret          string
	site                                               string
	number                                             int
}

var buckets = []bucket{
	{host: bucketS3, provider: originauth.ProviderS3, algorithm: originauth.AlgorithmS3, region: "us-east-1", service: "s3",
		rule: "0f3a0000-0000-4000-8000-0000000b0001", accessKey: "AKIDEXTRASS3", nodeSecret: "s3/Secret+Key1", site: "s3.feat.test", number: 21},
	{host: bucketOSS, provider: originauth.ProviderOSS, algorithm: originauth.AlgorithmOSS, bucket: "extrasbkt", region: "cn-hangzhou", service: "oss",
		rule: "0f3a0000-0000-4000-8000-0000000b0002", accessKey: "AKIDEXTRASOSS", nodeSecret: "oss-Secret-Key2", site: "oss.feat.test", number: 22},
	{host: bucketCOS, provider: originauth.ProviderCOS, algorithm: originauth.AlgorithmCOS, region: "ap-guangzhou", service: "cos",
		rule: "0f3a0000-0000-4000-8000-0000000b0003", accessKey: "AKIDEXTRASCOS", nodeSecret: "cos-Secret-Key3", site: "cos.feat.test", number: 23},
	// the node holds a wrong secret: the bucket refuses (403)
	{host: bucketBad, provider: originauth.ProviderS3, algorithm: originauth.AlgorithmS3, region: "us-east-1", service: "s3",
		rule: "0f3a0000-0000-4000-8000-0000000b0004", accessKey: "AKIDEXTRASBAD", nodeSecret: "wrong-secret", originSecret: "right-secret",
		site: "s3bad.feat.test", number: 24},
}

func (b bucket) secret() string {
	if b.originSecret != "" {
		return b.originSecret
	}
	return b.nodeSecret
}

func (b bucket) object(now time.Time) originauth.SecretObject {
	credential := originauth.Credential{SchemaVersion: originauth.CredentialVersion, Provider: b.provider, AccessKeyID: b.accessKey,
		SecretAccessKey: b.nodeSecret, NotBeforeUnix: now.Add(-time.Minute).Unix(), ExpiresAtUnix: now.Add(365 * 24 * time.Hour).Unix()}
	return originauth.SecretObject{Schema: originauth.SecretObjectSchema, RuleID: b.rule, Revision: 1, Rule: originauth.SecretRule{
		RuleID: b.rule, Provider: b.provider, Algorithm: b.algorithm, Endpoint: originauth.Endpoint{Scheme: "https", Host: b.host, Port: 443},
		Bucket: b.bucket, PathPrefix: "/", Region: b.region, Service: b.service, SignatureTTLSeconds: 900,
		CurrentKey: originauth.SecretKey{KeyID: "k1", Credential: credential}}}
}

func (b bucket) siteObject() edgesite.Site {
	site := baseSite(b.number, b.site)
	pool := &site.Origin.Pools[0]
	pool.Endpoints = []edgesite.Endpoint{{ID: "o", Scheme: "https", Host: b.host, Port: 443, Weight: 1, TrustAnchor: "system"}}
	pool.RequestHost = &edgesite.RequestHost{Mode: edgesite.RequestHostOrigin}
	site.Origin.Auth = []edgesite.OriginAuth{{PoolID: "primary", Endpoint: "https://" + b.host,
		Secret: edgesite.Ref{Kind: edgesite.RefOriginAuthSecret, ID: b.rule, Revision: 1}}}
	return site
}

// bucketSeen is what the bucket saw of the last request to it.
type bucketSeen struct {
	host, authorization, verdict, target string
}

type bucketServer struct {
	mu   sync.Mutex
	seen map[string]bucketSeen
}

func (s *bucketServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var b *bucket
	for index := range buckets {
		if buckets[index].host == r.Host {
			b = &buckets[index]
		}
	}
	verdict := "unknown host"
	if b != nil {
		switch b.provider {
		case originauth.ProviderS3:
			verdict = verifyS3(r, b)
		case originauth.ProviderOSS:
			verdict = verifyOSS(r, b)
		default:
			verdict = verifyCOS(r, b)
		}
	}
	s.mu.Lock()
	s.seen[r.Host] = bucketSeen{host: r.Host, authorization: r.Header.Get("Authorization"), verdict: verdict, target: r.RequestURI}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain")
	if verdict != "ok" {
		w.Header().Set("x-amz-request-id", "extrasreq-denied")
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprintf(w, "AccessDenied %s\n", verdict)
		return
	}
	_, _ = fmt.Fprintf(w, "bucket %s %s\n", r.Host, r.URL.Path)
}

func (s *bucketServer) last(host string) bucketSeen {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen[host]
}

// ------------------------------------------------ signature verification
// Each provider's documented algorithm, written from its specification
// (not from the node's Lua), with the bucket's own copy of the key.

// encode: RFC 3986 percent-encoding, unreserved characters kept, "/" kept
// when slash.
func encode(value string, slash bool) string {
	var out strings.Builder
	for _, c := range []byte(value) {
		if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' || slash && c == '/' {
			out.WriteByte(c)
		} else {
			fmt.Fprintf(&out, "%%%02X", c)
		}
	}
	return out.String()
}

type pair struct{ name, value string }

func queryPairs(raw string) []pair {
	var pairs []pair
	for _, part := range strings.Split(raw, "&") {
		if part == "" {
			continue
		}
		name, value, _ := strings.Cut(part, "=")
		name, _ = url.PathUnescape(name)
		value, _ = url.PathUnescape(value)
		pairs = append(pairs, pair{name, value})
	}
	return pairs
}

func hmacOf(newHash func() hash.Hash, key []byte, data string) []byte {
	mac := hmac.New(newHash, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func sha256Hex(data string) string {
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

// recent: an ISO 8601 basic timestamp within 15 minutes of now, on date.
func recent(stamp, date string) bool {
	at, err := time.Parse("20060102T150405Z", stamp)
	return err == nil && strings.HasPrefix(stamp, date) && time.Since(at).Abs() < 15*time.Minute
}

// v4Fields splits "<algorithm> k=v<sep>k=v...".
func v4Fields(authorization, algorithm, separator string) map[string]string {
	rest, ok := strings.CutPrefix(authorization, algorithm+" ")
	if !ok {
		return nil
	}
	fields := map[string]string{}
	for _, part := range strings.Split(rest, separator) {
		name, value, _ := strings.Cut(part, "=")
		fields[name] = value
	}
	return fields
}

// verifyS3: AWS Signature Version 4 (header based, S3).
func verifyS3(r *http.Request, b *bucket) string {
	fields := v4Fields(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256", ", ")
	scope := strings.Split(fields["Credential"], "/")
	if len(scope) != 5 || scope[0] != b.accessKey || scope[2] != b.region || scope[3] != "s3" || scope[4] != "aws4_request" {
		return "credential scope " + fields["Credential"]
	}
	stamp, payload := r.Header.Get("X-Amz-Date"), r.Header.Get("X-Amz-Content-Sha256")
	if !recent(stamp, scope[1]) || payload != sha256Hex("") {
		return "date or payload hash"
	}
	signed := strings.Split(fields["SignedHeaders"], ";")
	if !sort.StringsAreSorted(signed) || strings.Join(signed, ";") != "host;x-amz-content-sha256;x-amz-date" {
		return "signed headers " + fields["SignedHeaders"]
	}
	var headers strings.Builder
	for _, name := range signed {
		value := r.Header.Get(name)
		if name == "host" {
			value = r.Host
		}
		headers.WriteString(name + ":" + strings.Join(strings.Fields(value), " ") + "\n")
	}
	query := []string{}
	for _, p := range queryPairs(r.URL.RawQuery) {
		query = append(query, encode(p.name, false)+"="+encode(p.value, false))
	}
	sort.Strings(query)
	canonical := strings.Join([]string{r.Method, encode(r.URL.Path, true), strings.Join(query, "&"), headers.String(),
		fields["SignedHeaders"], payload}, "\n")
	toSign := "AWS4-HMAC-SHA256\n" + stamp + "\n" + strings.Join(scope[1:], "/") + "\n" + sha256Hex(canonical)
	key := []byte("AWS4" + b.secret())
	for _, part := range scope[1:] {
		key = hmacOf(sha256.New, key, part)
	}
	if !hmac.Equal([]byte(hex.EncodeToString(hmacOf(sha256.New, key, toSign))), []byte(fields["Signature"])) {
		return "signature mismatch"
	}
	return "ok"
}

// verifyOSS: Alibaba Cloud OSS V4 signature (header based).
func verifyOSS(r *http.Request, b *bucket) string {
	fields := v4Fields(r.Header.Get("Authorization"), "OSS4-HMAC-SHA256", ",")
	scope := strings.Split(fields["Credential"], "/")
	if len(scope) != 5 || scope[0] != b.accessKey || scope[2] != b.region || scope[3] != "oss" || scope[4] != "aliyun_v4_request" {
		return "credential scope " + fields["Credential"]
	}
	stamp, payload := r.Header.Get("X-Oss-Date"), r.Header.Get("X-Oss-Content-Sha256")
	if !recent(stamp, scope[1]) || payload != "UNSIGNED-PAYLOAD" {
		return "date or payload"
	}
	additional := strings.Split(fields["AdditionalHeaders"], ";")
	if strings.Join(additional, ";") != "host" {
		return "additional headers " + fields["AdditionalHeaders"]
	}
	// canonical headers: every x-oss-* header and the additional headers
	values := map[string]string{"host": r.Host}
	for name := range r.Header {
		if lower := strings.ToLower(name); strings.HasPrefix(lower, "x-oss-") {
			values[lower] = strings.TrimSpace(r.Header.Get(name))
		}
	}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	var headers strings.Builder
	for _, name := range names {
		headers.WriteString(name + ":" + values[name] + "\n")
	}
	query := []string{}
	for _, p := range queryPairs(r.URL.RawQuery) {
		item := encode(p.name, false)
		if p.value != "" {
			item += "=" + encode(p.value, false)
		}
		query = append(query, item)
	}
	sort.Strings(query)
	canonical := strings.Join([]string{r.Method, "/" + b.bucket + encode(r.URL.Path, true), strings.Join(query, "&"), headers.String(),
		fields["AdditionalHeaders"], payload}, "\n")
	toSign := "OSS4-HMAC-SHA256\n" + stamp + "\n" + strings.Join(scope[1:], "/") + "\n" + sha256Hex(canonical)
	key := []byte("aliyun_v4" + b.secret())
	for _, part := range scope[1:] {
		key = hmacOf(sha256.New, key, part)
	}
	if !hmac.Equal([]byte(hex.EncodeToString(hmacOf(sha256.New, key, toSign))), []byte(fields["Signature"])) {
		return "signature mismatch"
	}
	return "ok"
}

// verifyCOS: Tencent Cloud COS request signature (q-sign-algorithm=sha1).
func verifyCOS(r *http.Request, b *bucket) string {
	fields := map[string]string{}
	for _, part := range strings.Split(r.Header.Get("Authorization"), "&") {
		name, value, _ := strings.Cut(part, "=")
		fields[name] = value
	}
	keyTime := fields["q-key-time"]
	from, until, _ := strings.Cut(fields["q-sign-time"], ";")
	start, _ := strconv.ParseInt(from, 10, 64)
	end, _ := strconv.ParseInt(until, 10, 64)
	now := time.Now().Unix()
	if fields["q-sign-algorithm"] != "sha1" || fields["q-ak"] != b.accessKey || fields["q-sign-time"] != keyTime ||
		now < start-60 || now > end || fields["q-header-list"] != "host" {
		return "authorization fields " + r.Header.Get("Authorization")
	}
	params, names := []string{}, []string{}
	for _, p := range queryPairs(r.URL.RawQuery) {
		params = append(params, strings.ToLower(encode(p.name, false))+"="+encode(p.value, false))
	}
	sort.Strings(params)
	for _, item := range params {
		name, _, _ := strings.Cut(item, "=")
		names = append(names, name)
	}
	if fields["q-url-param-list"] != strings.Join(names, ";") {
		return "url param list " + fields["q-url-param-list"]
	}
	httpString := strings.ToLower(r.Method) + "\n" + r.URL.Path + "\n" + strings.Join(params, "&") + "\nhost=" + encode(r.Host, false) + "\n"
	sum := sha1.Sum([]byte(httpString))
	toSign := "sha1\n" + keyTime + "\n" + hex.EncodeToString(sum[:]) + "\n"
	signKey := hex.EncodeToString(hmacOf(sha1.New, []byte(b.secret()), keyTime))
	if !hmac.Equal([]byte(hex.EncodeToString(hmacOf(sha1.New, []byte(signKey), toSign))), []byte(fields["q-signature"])) {
		return "signature mismatch"
	}
	return "ok"
}

// ------------------------------------------------ DNS

// dnsServer answers A queries of names with 127.0.0.1 (UDP resolver:53),
// NXDOMAIN otherwise.
func dnsServer(names map[string]bool) (net.PacketConn, error) {
	conn, err := net.ListenPacket("udp", resolver+":53")
	if err != nil {
		return nil, err
	}
	go func() {
		buffer := make([]byte, 512)
		for {
			n, peer, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			if n < 17 {
				continue
			}
			query := buffer[:n]
			var labels []string
			offset := 12
			for offset < n && query[offset] != 0 && offset+1+int(query[offset]) < n {
				labels = append(labels, string(query[offset+1:offset+1+int(query[offset])]))
				offset += 1 + int(query[offset])
			}
			offset++
			if offset+4 > n {
				continue
			}
			answer := append([]byte{}, query[:offset+4]...)
			answer[2], answer[3] = 0x81, 0x80
			if names[strings.ToLower(strings.Join(labels, "."))] {
				if binary.BigEndian.Uint16(query[offset:]) == 1 {
					binary.BigEndian.PutUint16(answer[6:], 1)
					answer = append(answer, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 1)
				}
			} else {
				answer[3] = 0x83
			}
			_, _ = conn.WriteTo(answer, peer)
		}
	}()
	return conn, nil
}

// ------------------------------------------------ run

func extrasStorage() {
	root := *state + "/extras-object-storage"
	pki, err := edgegolden.NewPKI()
	if err != nil {
		check("object-storage-pki", false, "%v", err)
		return
	}
	ca := pki.CAs["origin"]
	names := map[string]bool{}
	hosts := []string{}
	for _, b := range buckets {
		names[b.host] = true
		hosts = append(hosts, b.host)
	}
	dns, err := dnsServer(names)
	if err != nil {
		check("object-storage-dns", false, "%v", err)
		return
	}
	defer dns.Close()
	certificate, err := ca.TLSCertificate(11, hosts...)
	if err != nil {
		check("object-storage-certificate", false, "%v", err)
		return
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:443", &tls.Config{Certificates: []tls.Certificate{certificate}})
	if err != nil {
		check("object-storage-bucket-listen", false, "%v", err)
		return
	}
	defer listener.Close()
	server := &bucketServer{seen: map[string]bucketSeen{}}
	go func() { _ = http.Serve(listener, server) }()

	systemCA := filepath.Join(root, "system-ca.pem")
	now := time.Now()
	before := func() error {
		if err := os.WriteFile(systemCA, ca.PEM, 0o644); err != nil {
			return err
		}
		objects := make([]originauth.SecretObject, 0, len(buckets))
		for _, b := range buckets {
			objects = append(objects, b.object(now))
		}
		return originauth.SecretObjectDir{Root: filepath.Join(root, edgeskeleton.OriginAuthDirectory), GID: workerGID()}.Write(objects)
	}
	sites := make([]edgesite.Site, 0, len(buckets))
	for _, b := range buckets {
		sites = append(sites, b.siteObject())
	}
	n, err := startTuned(root, sites, false, nil, before, "", func(input *goldendyn.ConfigInput) {
		input.Node = &edgeskeleton.Node{Resolvers: []string{resolver}, SystemCABundle: systemCA}
	})
	if err != nil {
		check("object-storage-start", false, "%v", err)
		return
	}
	defer n.stop()
	v := newVisitor("127.0.0.1")

	targets := map[string]string{
		bucketS3:  "/dir/a%20b.txt?v=2&a=1",
		bucketOSS: "/o/x.txt?b=1&a",
		bucketCOS: "/c/x%20y.txt?Z=1&a=b",
	}
	prefixes := map[string]string{bucketS3: "AWS4-HMAC-SHA256 Credential=AKIDEXTRASS3/", bucketOSS: "OSS4-HMAC-SHA256 Credential=AKIDEXTRASOSS/",
		bucketCOS: "q-sign-algorithm=sha1&q-ak=AKIDEXTRASCOS&"}
	for _, b := range buckets[:3] {
		id := "object-storage-" + strings.ToUpper(b.provider)
		r := v.get(b.site, targets[b.host], nil)
		seen := server.last(b.host)
		path, _ := url.PathUnescape(strings.SplitN(targets[b.host], "?", 2)[0])
		check(id+"-signed", r.status == 200 && r.body == "bucket "+b.host+" "+path+"\n" && seen.verdict == "ok",
			"status=%d bucket verdict=%q (signature recomputed with the bucket's key)", r.status, seen.verdict)
		check(id+"-host", seen.host == b.host, "Host at the bucket=%q", seen.host)
		check(id+"-format", strings.HasPrefix(seen.authorization, prefixes[b.host]), "Authorization=%.60q", seen.authorization)
		check(id+"-target", seen.target == targets[b.host], "request target at the bucket=%q", seen.target)
	}

	bad := buckets[3]
	r := v.get(bad.site, "/denied.txt", nil)
	seen := server.last(bad.host)
	check("object-storage-403-passed", r.status == 403 && seen.verdict == "signature mismatch", "status=%d verdict=%q", r.status, seen.verdict)
	time.Sleep(200 * time.Millisecond)
	log := n.errorLog()
	warn := firstLine(log, "cdnca originauth: origin refused the signed request (403)")
	check("object-storage-403-warn", strings.Contains(warn, "[warn]") && strings.Contains(warn, "site="+siteID(bad.number)) &&
		strings.Contains(warn, "pool=primary") && strings.Contains(warn, "secret="+bad.rule+"@1") &&
		strings.Contains(warn, "endpoint=https://"+bad.host) && strings.Contains(warn, "request_id=extrasreq-denied"), "%s", warn)
	for _, b := range buckets[:3] {
		if strings.Contains(log, "site="+siteID(b.number)+" pool") {
			check("object-storage-no-warn-"+b.provider, false, "a bucket that accepted is logged as refused")
		}
	}
	if strings.Contains(log, "[error]") || strings.Contains(log, "[crit]") {
		check("object-storage-error-log", false, "%s", firstErrorLine(log))
	}
}
