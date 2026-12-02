package httpapi

import (
	"net/http"

	"github.com/cdnca/cdnca/services/control-api/internal/contentblock"
	"github.com/cdnca/cdnca/services/control-api/internal/contentblockhttp"
)

// mountContentBlocks mounts 内容封禁 (contentblockhttp) when the
// server has a database.
func (s *Server) mountContentBlocks(mux *http.ServeMux) {
	if s.pool == nil {
		return
	}
	handler, err := contentblockhttp.NewHandler(contentblockhttp.Dependencies{
		Service:      contentblock.NewService(contentblock.NewStore(s.pool, s.now)),
		Authenticate: s.authenticatedPrincipal,
		RequestID:    func(r *http.Request) string { return requestID(r.Context()) },
		SourceIP:     func(r *http.Request) string { return s.requestInfo(r).SourceIP },
	})
	if err != nil {
		return
	}
	for _, pattern := range contentblockhttp.Routes {
		mux.Handle(pattern, handler)
	}
}
