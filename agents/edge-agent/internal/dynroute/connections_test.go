package dynroute

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cdnca/cdnca/libs/edgeconfig/edgeskeleton"
)

func TestControlGetBoundaries(t *testing.T) {
	// Unix socket paths are short even when the platform test directory is long.
	root, err := os.MkdirTemp("/tmp", "ce-control-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	socket := filepath.Join(root, edgeskeleton.ControlSocket)
	if err := os.MkdirAll(filepath.Dir(socket), 0700); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			if !r.Close {
				t.Error("one-shot read left an idle control socket")
			}
			w.Write([]byte("{}"))
		case "/redirect":
			http.Redirect(w, r, "/ok", http.StatusTemporaryRedirect)
		case "/limit", "/oversize":
			w.(http.Flusher).Flush()
			w.Write([]byte(strings.Repeat(" ", 8<<20)))
			if r.URL.Path == "/oversize" {
				w.Write([]byte("x"))
			}
		default:
			http.NotFound(w, r)
		}
	})}
	go server.Serve(listener)
	defer server.Close()
	r := &Runtime{config: Config{StateRoot: root}}
	if body, err := r.controlGet(t.Context(), "/ok"); err != nil || string(body) != "{}" {
		t.Fatalf("read valid response: %v", err)
	}
	if body, err := r.controlGet(t.Context(), "/limit"); err != nil || len(body) != 8<<20 {
		t.Fatalf("read %d bytes at limit: %v", len(body), err)
	}
	for _, path := range []string{"/redirect", "/oversize"} {
		if body, err := r.controlGet(t.Context(), path); err == nil || body != nil {
			t.Errorf("%s returned %d bytes, %v", path, len(body), err)
		}
	}
	if result, err := r.RUMMinutes(t.Context()); err != nil || result != nil {
		t.Errorf("optional RUM endpoint: %v, %v", result, err)
	}
}

func TestParseSiteConnections(t *testing.T) {
	got, evidence, err := parseSiteConnections([]byte(`{"b|443":1,"a|80":3,"a|443":2}`))
	if err != nil || len(got) != 3 || got[0] != (SiteConnection{"a", 80, 3}) || got[2] != (SiteConnection{"b", 443, 1}) || evidence == ([32]byte{}) {
		t.Fatalf("%+v %v", got, err)
	}
	if got, _, err := parseSiteConnections([]byte(`{}`)); err != nil || len(got) != 0 {
		t.Fatalf("empty: %+v %v", got, err)
	}
	for _, bad := range []string{`{"a":1}`, `{"a|0":1}`, `{"|80":1}`, `[]`} {
		if _, _, err := parseSiteConnections([]byte(bad)); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
}
