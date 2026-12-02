package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/cdnca/cdnca/libs/edgeconfig/edgesite"
)

// extras: the node features (content blocking, object storage
// origins, gRPC origins), one node each.
func extrasRun() {
	extrasContentBlock()
	extrasStorage()
	extrasGRPC()
}

const extrasOriginAddr = "127.0.0.1:19931"

// extrasOrigin: the origin. /img/photo, /c/t/*, /f/target and /u/pic
// answer image/jpeg without an extension in the path, /f/pic and /f/doc
// redirect (302) to /f/target and /f/text, /c/* is cacheable, every
// response carries X-Extras-Origin; it counts the requests of each path.
type extrasOrigin struct {
	mu   sync.Mutex
	hits map[string]int
}

func (o *extrasOrigin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	o.hits[r.URL.Path]++
	o.mu.Unlock()
	w.Header().Set("X-Extras-Origin", "1")
	if strings.HasPrefix(r.URL.Path, "/c/") {
		w.Header().Set("Cache-Control", "public, max-age=300")
	}
	switch {
	case r.URL.Path == "/f/pic" || r.URL.Path == "/f/doc":
		target := map[string]string{"/f/pic": "/f/target", "/f/doc": "/f/text"}[r.URL.Path]
		http.Redirect(w, r, target, http.StatusFound)
		return
	case r.URL.Path == "/img/photo" || strings.HasPrefix(r.URL.Path, "/c/t/") || r.URL.Path == "/f/target" || r.URL.Path == "/u/pic":
		w.Header().Set("Content-Type", "image/jpeg")
	case strings.HasSuffix(r.URL.Path, ".png"):
		w.Header().Set("Content-Type", "image/png")
	default:
		w.Header().Set("Content-Type", "text/plain")
	}
	_, _ = io.WriteString(w, "extras-origin "+r.URL.Path+"\n")
}

func (o *extrasOrigin) count(path string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.hits[path]
}

const (
	cbHost   = "cb.feat.test"
	cbAlias  = "cb2.feat.test"
	cbCached = "cbc.feat.test"
	cbNone   = "cbn.feat.test"

	cbFollow     = "cbf.feat.test"
	cbUnbuffered = "cbu.feat.test"
)

func cbRule(number int, match, host, path, kind string) edgesite.ContentBlockRule {
	return edgesite.ContentBlockRule{ID: fmt.Sprintf("0f3a0000-0000-4000-8000-0000000c%04d", number), Match: match, Host: host, Path: path, Type: kind}
}

func extrasSite(number int, host string) edgesite.Site {
	site := baseSite(number, host)
	site.Origin.Pools[0].Endpoints[0].Port = 19931
	return site
}

// blocked: the fixed page with 451, nothing of the origin's response.
func blocked(r reply) bool {
	return r.status == edgesite.ContentBlockStatus && strings.Contains(r.body, "451") &&
		!strings.Contains(r.body, "extras-origin") && r.header.Get("X-Extras-Origin") == "" && r.header.Get("Cache-Control") == "no-store"
}

func passed(r reply, path string) bool {
	return r.status == 200 && r.body == "extras-origin "+path+"\n"
}

func extrasContentBlock() {
	origin := &extrasOrigin{hits: map[string]int{}}
	listener, err := net.Listen("tcp", extrasOriginAddr)
	if err != nil {
		check("content-block-origin", false, "%v", err)
		return
	}
	defer listener.Close()
	go func() { _ = http.Serve(listener, origin) }()

	site := extrasSite(31, cbHost)
	site.Hosts.Aliases = []string{cbAlias}
	site.ContentBlock = &edgesite.ContentBlock{Rules: []edgesite.ContentBlockRule{
		cbRule(1, edgesite.ContentBlockMatchPath, "", "/path/exact.txt", ""),
		cbRule(2, edgesite.ContentBlockMatchPathPrefix, "", "/img/", edgesite.ContentBlockTypeImage),
		cbRule(3, edgesite.ContentBlockMatchPathPrefix, "", "/pp/", ""),
		cbRule(4, edgesite.ContentBlockMatchURL, cbHost, "/url/exact.html", ""),
		cbRule(5, edgesite.ContentBlockMatchURLPrefix, cbHost, "/urlp/", ""),
	}}
	cached := withCache(extrasSite(32, cbCached))
	cached.CacheStatusHeader = true
	none := extrasSite(33, cbNone)
	// the origin follow and unbuffered locations (ngx.exec, no cache)
	follow := extrasSite(34, cbFollow)
	follow.Origin.FollowRedirect = &edgesite.FollowRedirect{MaxHops: 2}
	follow.ContentBlock = &edgesite.ContentBlock{Rules: []edgesite.ContentBlockRule{cbRule(8, edgesite.ContentBlockMatchPathPrefix, "", "/f/", edgesite.ContentBlockTypeImage)}}
	unbuffered := extrasSite(35, cbUnbuffered)
	unbuffered.Origin.Unbuffered = []string{edgesite.UnbufferedResponse}
	unbuffered.ContentBlock = &edgesite.ContentBlock{Rules: []edgesite.ContentBlockRule{cbRule(9, edgesite.ContentBlockMatchPathPrefix, "", "/u/", edgesite.ContentBlockTypeImage)}}
	sites := []edgesite.Site{site, cached, none, follow, unbuffered}
	n, err := start(*state+"/extras-content-block", sites, false, nil, nil, "")
	if err != nil {
		check("content-block-start", false, "%v", err)
		return
	}
	defer n.stop()
	v := newVisitor("127.0.0.1")

	// the four matches
	check("content-block-url", blocked(v.get(cbHost, "/url/exact.html", nil)) && origin.count("/url/exact.html") == 0, "url: host+path exact -> 451, origin not asked")
	check("content-block-url-other-name", passed(v.get(cbAlias, "/url/exact.html", nil), "/url/exact.html"), "url on the site's other name -> 200")
	check("content-block-url-longer", passed(v.get(cbHost, "/url/exact.html2", nil), "/url/exact.html2"), "url is exact: a longer path -> 200")
	check("content-block-url-prefix", blocked(v.get(cbHost, "/urlp/a/b.html", nil)), "url_prefix: host+path prefix -> 451")
	check("content-block-url-prefix-other-name", passed(v.get(cbAlias, "/urlp/a/b.html", nil), "/urlp/a/b.html"), "url_prefix on the other name -> 200")
	check("content-block-path", blocked(v.get(cbHost, "/path/exact.txt", nil)) && blocked(v.get(cbAlias, "/path/exact.txt", nil)), "path exact on both names -> 451")
	check("content-block-path-longer", passed(v.get(cbHost, "/path/exact.txt.bak", nil), "/path/exact.txt.bak"), "path is exact -> 200")
	check("content-block-path-prefix", blocked(v.get(cbAlias, "/pp/x/y", nil)), "path_prefix -> 451")
	check("content-block-path-prefix-boundary", passed(v.get(cbHost, "/ppx", nil), "/ppx"), "/ppx is outside /pp/ -> 200")
	check("content-block-pass", passed(v.get(cbHost, "/free.html", nil), "/free.html"), "unmatched path -> 200 from origin")
	// the query never counts, the decoded path does
	check("content-block-query", blocked(v.get(cbHost, "/url/exact.html?a=1&b=2", nil)) && blocked(v.get(cbHost, "/path/exact.txt?x", nil)),
		"query does not change the match")
	check("content-block-decoded", blocked(v.get(cbHost, "/path/%65xact.txt", nil)), "percent-encoded path is matched decoded")
	head := v.send("HEAD", cbHost, "/pp/h", "", nil)
	check("content-block-head", head.status == 451 && head.body == "", "HEAD -> 451 without body, status=%d", head.status)
	// type image: the extension in access, the Content-Type in the header filter
	check("content-block-type-ext", blocked(v.get(cbHost, "/img/a.png", nil)) && origin.count("/img/a.png") == 0, "image extension -> 451 before the origin")
	check("content-block-type-ext-other", passed(v.get(cbHost, "/img/a.txt", nil), "/img/a.txt"), "text under /img/ -> 200")
	photo := v.get(cbHost, "/img/photo", nil)
	check("content-block-type-content-type", blocked(photo) && origin.count("/img/photo") == 1, "image/jpeg without extension -> 451 after the origin, status=%d", photo.status)
	check("content-block-type-video-ext", passed(v.get(cbHost, "/img/clip.mp4", nil), "/img/clip.mp4"), "video extension under an image rule -> 200")

	// a cached object stops being served once blocked
	first, second := v.get(cbCached, "/c/obj.png", nil), v.get(cbCached, "/c/obj.png", nil)
	typed := v.get(cbCached, "/c/t/pic", nil)
	typedHit := v.get(cbCached, "/c/t/pic", nil)
	check("content-block-cache-before", passed(first, "/c/obj.png") && passed(second, "/c/obj.png") && second.header.Get("X-CDN-Cache") == "HIT" &&
		passed(typed, "/c/t/pic") && typedHit.header.Get("X-CDN-Cache") == "HIT" && origin.count("/c/obj.png") == 1,
		"cached before blocking (second=%s typed=%s)", second.header.Get("X-CDN-Cache"), typedHit.header.Get("X-CDN-Cache"))
	cached.Revision = 2
	cached.ContentBlock = &edgesite.ContentBlock{Rules: []edgesite.ContentBlockRule{
		cbRule(6, edgesite.ContentBlockMatchPath, "", "/c/obj.png", ""),
		cbRule(7, edgesite.ContentBlockMatchPathPrefix, "", "/c/t/", edgesite.ContentBlockTypeImage),
	}}
	sites[1] = cached
	if err := n.activate(sites); err != nil {
		check("content-block-reactivate", false, "%v", err)
		return
	}
	check("content-block-cache-blocked", blocked(v.get(cbCached, "/c/obj.png", nil)), "cached object blocked by path -> 451")
	hit := v.get(cbCached, "/c/t/pic", nil)
	check("content-block-cache-blocked-type", blocked(hit) && origin.count("/c/t/pic") == 1,
		"cached image/jpeg blocked by Content-Type -> 451: status=%d cache=%s origin hits=%d", hit.status, hit.header.Get("X-CDN-Cache"), origin.count("/c/t/pic"))
	// the same rule on an object not cached yet (the cache variant's pass)
	miss := v.get(cbCached, "/c/t/fresh", nil)
	check("content-block-cache-site-type-miss", blocked(miss), "image/jpeg from the origin on a caching site -> 451: status=%d cache=%s",
		miss.status, miss.header.Get("X-CDN-Cache"))
	check("content-block-cache-other", passed(v.get(cbCached, "/c/free.txt", nil), "/c/free.txt"), "unblocked path of the cached site -> 200")

	// origin follow: the followed response's Content-Type decides
	followed := v.get(cbFollow, "/f/pic", nil)
	check("content-block-follow-type", blocked(followed) && origin.count("/f/target") == 1,
		"followed redirect to image/jpeg -> 451: status=%d (origin /f/target hits=%d)", followed.status, origin.count("/f/target"))
	check("content-block-follow-other", passed(v.get(cbFollow, "/f/doc", nil), "/f/text"), "followed redirect to text -> 200")
	// unbuffered location
	streamed := v.get(cbUnbuffered, "/u/pic", nil)
	check("content-block-unbuffered-type", blocked(streamed) && origin.count("/u/pic") == 1, "unbuffered image/jpeg -> 451: status=%d", streamed.status)
	check("content-block-unbuffered-other", passed(v.get(cbUnbuffered, "/u/text", nil), "/u/text"), "unbuffered text -> 200")

	// a site without content_block is untouched
	ok := true
	for _, path := range []string{"/url/exact.html", "/urlp/a/b.html", "/path/exact.txt", "/pp/x/y", "/img/a.png", "/img/photo"} {
		ok = ok && passed(v.get(cbNone, path, nil), path)
	}
	check("content-block-other-site", ok, "site without content_block serves every blocked path of the other sites")
	if log := n.errorLog(); strings.Contains(log, "[error]") || strings.Contains(log, "[crit]") {
		check("content-block-error-log", false, "%s", firstErrorLine(log))
	}
}

func firstErrorLine(log string) string {
	if line := firstLine(log, "[crit]"); line != "" {
		return line
	}
	return firstLine(log, "[error]")
}
