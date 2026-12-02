// Package contentblockhttp is the HTTP API of 内容封禁
// (internal/contentblock): /v1/content-blocks for tenants,
// /v1/admin/content-blocks for platform administrators (platform-wide items
// and any site). Reads need security_policies.read, writes
// security_policies.manage.
package contentblockhttp

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/cdnca/cdnca/services/control-api/internal/contentblock"
	"github.com/cdnca/cdnca/services/control-api/internal/identity"
	"github.com/google/uuid"
)

const maxBodyBytes = 4 << 20

// Dependencies: Authenticate is the session (or API key) principal;
// RequestID and SourceIP the request facts httpapi derives.
type Dependencies struct {
	Service      *contentblock.Service
	Authenticate func(*http.Request) (identity.Principal, error)
	RequestID    func(*http.Request) string
	SourceIP     func(*http.Request) string
}

type Handler struct {
	deps Dependencies
	mux  *http.ServeMux
}

// Routes are the patterns httpapi mounts the handler on.
var Routes = []string{
	"GET /v1/content-blocks", "POST /v1/content-blocks", "POST /v1/content-blocks/import",
	"POST /v1/content-blocks/{id}/lift", "DELETE /v1/content-blocks/{id}",
	"GET /v1/admin/content-blocks", "POST /v1/admin/content-blocks", "POST /v1/admin/content-blocks/import",
	"POST /v1/admin/content-blocks/{id}/lift", "DELETE /v1/admin/content-blocks/{id}",
}

func NewHandler(deps Dependencies) (*Handler, error) {
	if deps.Service == nil || deps.Authenticate == nil || deps.RequestID == nil || deps.SourceIP == nil {
		return nil, errors.New("content block handler: missing dependency")
	}
	handler := &Handler{deps: deps, mux: http.NewServeMux()}
	for _, prefix := range []string{"/v1", "/v1/admin"} {
		platform := prefix == "/v1/admin"
		handler.mux.HandleFunc("GET "+prefix+"/content-blocks", func(w http.ResponseWriter, r *http.Request) { handler.list(w, r, platform) })
		handler.mux.HandleFunc("POST "+prefix+"/content-blocks", func(w http.ResponseWriter, r *http.Request) { handler.create(w, r, platform) })
		handler.mux.HandleFunc("POST "+prefix+"/content-blocks/import", func(w http.ResponseWriter, r *http.Request) { handler.importItems(w, r, platform) })
		handler.mux.HandleFunc("POST "+prefix+"/content-blocks/{id}/lift", func(w http.ResponseWriter, r *http.Request) { handler.lift(w, r, platform) })
		handler.mux.HandleFunc("DELETE "+prefix+"/content-blocks/{id}", func(w http.ResponseWriter, r *http.Request) { handler.remove(w, r, platform) })
	}
	return handler, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) { h.mux.ServeHTTP(w, r) }

// actor authenticates and authorizes: /v1/admin needs a platform principal,
// /v1 a tenant one.
func (h *Handler) actor(w http.ResponseWriter, r *http.Request, platform, manage bool) (contentblock.Actor, bool) {
	principal, err := h.deps.Authenticate(r)
	if err != nil {
		h.writeError(w, r, http.StatusUnauthorized, "invalid_session", "authentication is required")
		return contentblock.Actor{}, false
	}
	if (platform && principal.ScopeKind != "platform") || (!platform && principal.ScopeKind != "tenant") {
		h.writeError(w, r, http.StatusForbidden, "permission_denied", "this scope cannot use this endpoint")
		return contentblock.Actor{}, false
	}
	permission := "security_policies.read"
	if manage {
		permission = "security_policies.manage"
	}
	if err := identity.Authorize(principal, permission); err != nil {
		h.writeError(w, r, http.StatusForbidden, "permission_denied", "permission is required")
		return contentblock.Actor{}, false
	}
	return contentblock.Actor{UserID: principal.UserID, ScopeID: principal.ScopeID, ScopeKind: principal.ScopeKind}, true
}

func (h *Handler) request(r *http.Request) contentblock.Request {
	return contentblock.Request{RequestID: h.deps.RequestID(r), SourceIP: h.deps.SourceIP(r)}
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request, platform bool) {
	actor, ok := h.actor(w, r, platform, false)
	if !ok {
		return
	}
	query := r.URL.Query()
	filter := contentblock.ListFilter{Status: query.Get("status"), Query: query.Get("q"), Global: query.Get("scope") == "global"}
	if raw := query.Get("site_id"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			h.writeError(w, r, http.StatusBadRequest, "validation_error", "site_id must be a UUID")
			return
		}
		filter.SiteID = &id
	}
	for name, target := range map[string]*int{"limit": &filter.Limit, "offset": &filter.Offset} {
		if raw := query.Get(name); raw != "" {
			value, err := strconv.Atoi(raw)
			if err != nil || value < 0 {
				h.writeError(w, r, http.StatusBadRequest, "validation_error", name+" must be a non-negative integer")
				return
			}
			*target = value
		}
	}
	result, err := h.deps.Service.List(r.Context(), actor, filter)
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request, platform bool) {
	actor, ok := h.actor(w, r, platform, true)
	if !ok {
		return
	}
	var input contentblock.Input
	if !h.decode(w, r, &input) {
		return
	}
	item, err := h.deps.Service.Create(r.Context(), actor, input, h.request(r))
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, item)
}

func (h *Handler) importItems(w http.ResponseWriter, r *http.Request, platform bool) {
	actor, ok := h.actor(w, r, platform, true)
	if !ok {
		return
	}
	var body struct {
		Items []contentblock.Input `json:"items"`
	}
	if !h.decode(w, r, &body) {
		return
	}
	result, err := h.deps.Service.Import(r.Context(), actor, body.Items, h.request(r))
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) lift(w http.ResponseWriter, r *http.Request, platform bool) {
	actor, ok := h.actor(w, r, platform, true)
	if !ok {
		return
	}
	id, ok := h.pathID(w, r)
	if !ok {
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if !h.decode(w, r, &body) {
		return
	}
	item, err := h.deps.Service.Lift(r.Context(), actor, id, body.Reason, h.request(r))
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (h *Handler) remove(w http.ResponseWriter, r *http.Request, platform bool) {
	actor, ok := h.actor(w, r, platform, true)
	if !ok {
		return
	}
	id, ok := h.pathID(w, r)
	if !ok {
		return
	}
	if _, err := h.deps.Service.Delete(r.Context(), actor, id, h.request(r)); err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) pathID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		h.writeError(w, r, http.StatusBadRequest, "validation_error", "id must be a UUID")
		return uuid.Nil, false
	}
	return id, true
}

func (h *Handler) decode(w http.ResponseWriter, r *http.Request, destination any) bool {
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))), "application/json") {
		h.writeError(w, r, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
		h.writeError(w, r, http.StatusBadRequest, "invalid_request", "request body is invalid")
		return false
	}
	return true
}

func (h *Handler) writeServiceError(w http.ResponseWriter, r *http.Request, err error) {
	code := contentblock.ErrorCode(err)
	status, message := http.StatusInternalServerError, "the request could not be completed"
	switch code {
	case "validation_error":
		status, message = http.StatusBadRequest, "the content block is invalid"
	case "not_found":
		status, message = http.StatusNotFound, "the site or content block was not found"
	case "permission_denied":
		status, message = http.StatusForbidden, "this content block cannot be changed by this account"
	case "content_block_exists":
		status, message = http.StatusConflict, "the same content block is already active"
	case "content_block_host_not_served":
		status, message = http.StatusBadRequest, "the URL's host is not one of the site's domains"
	case "content_block_lifted":
		status, message = http.StatusConflict, "the content block is already lifted"
	}
	h.writeError(w, r, status, code, message)
}

func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{
		"code": code, "message": message, "request_id": h.deps.RequestID(r),
	}})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	encoded, err := json.Marshal(value)
	if err != nil {
		status, encoded = http.StatusInternalServerError, []byte(`{"error":{"code":"internal_error","message":"the response could not be encoded"}}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(encoded, '\n'))
}
