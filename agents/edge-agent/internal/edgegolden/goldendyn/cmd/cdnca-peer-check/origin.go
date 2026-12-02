package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
)

// fetch is what the origin saw of one path: how often it came, from which
// addresses, and every X-Cdnca-L2-Hop it carried.
type fetch struct {
	N    int      `json:"n"`
	From []string `json:"from"`
	Hop  []string `json:"hop"`
}

type originServer struct {
	mu    sync.Mutex
	paths map[string]*fetch
}

func (o *originServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/__stats":
		o.mu.Lock()
		raw, _ := json.Marshal(o.paths)
		o.mu.Unlock()
		_, _ = w.Write(raw)
		return
	case "/__reset":
		o.mu.Lock()
		o.paths = map[string]*fetch{}
		o.mu.Unlock()
		return
	}
	address, _, _ := net.SplitHostPort(r.RemoteAddr)
	o.mu.Lock()
	entry := o.paths[r.URL.Path]
	if entry == nil {
		entry = &fetch{}
		o.paths[r.URL.Path] = entry
	}
	entry.N++
	entry.From = append(entry.From, address)
	if hop := r.Header.Get("X-Cdnca-L2-Hop"); hop != "" {
		entry.Hop = append(entry.Hop, hop)
	}
	o.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "public, max-age=600")
	_, _ = io.WriteString(w, body(r.URL.Path))
}

func runOrigin() {
	origin := &originServer{paths: map[string]*fetch{}}
	err := http.ListenAndServe(fmt.Sprintf(":%d", originPort), origin)
	fmt.Println("FAIL origin", err)
	failures++
}

// originStats reads the origin's paths with a prefix.
func originStats(prefix string) map[string]*fetch {
	result := map[string]*fetch{}
	response, err := http.Get(fmt.Sprintf("http://%s:%d/__stats", *addrO, originPort))
	if err != nil {
		check("origin.stats", false, "%v", err)
		return result
	}
	defer response.Body.Close()
	all := map[string]*fetch{}
	_ = json.NewDecoder(response.Body).Decode(&all)
	for path, entry := range all {
		if strings.HasPrefix(path, prefix) {
			result[path] = entry
		}
	}
	return result
}

func originReset() {
	response, err := http.Post(fmt.Sprintf("http://%s:%d/__reset", *addrO, originPort), "text/plain", nil)
	if err == nil {
		response.Body.Close()
	}
}
