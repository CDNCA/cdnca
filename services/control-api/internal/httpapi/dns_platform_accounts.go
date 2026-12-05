package httpapi

import (
	"net/http"

	"github.com/cdnca/cdnca/services/control-api/internal/dnsacme"
	"github.com/cdnca/cdnca/services/control-api/internal/identity"
	"github.com/google/uuid"
)

// 节点管理 > DNS配置 › DNS 账号: each
// CNAME domain names the account whose provider hosts it.

type platformDNSAccountRequest struct {
	Name         string            `json:"name"`
	ProviderType string            `json:"provider_type"`
	Credentials  map[string]string `json:"credentials,omitempty"`
	IsDefault    *bool             `json:"is_default,omitempty"`
}

func (s *Server) handleListPlatformDNSAccounts(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requirePermission(w, r, "dns.read")
	if !ok {
		return
	}
	items, err := s.dnsacme.ListPlatformAccounts(r.Context(), dnsActor(principal))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleCreatePlatformDNSAccount(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requirePermission(w, r, "dns.manage")
	if !ok {
		return
	}
	key, ok := s.idempotencyKey(w, r)
	if !ok {
		return
	}
	var body platformDNSAccountRequest
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeAPIError(w, r, http.StatusBadRequest, "invalid_request", "request body is invalid")
		return
	}
	if body.IsDefault != nil {
		clear(body.Credentials)
		s.writeAPIError(w, r, http.StatusBadRequest, "validation_error", "select an existing account as default")
		return
	}
	result, err := s.dnsacme.SavePlatformAccount(r.Context(), dnsActor(principal), dnsacme.PlatformAccountRequest{
		Name: body.Name, ProviderType: body.ProviderType, Credentials: body.Credentials,
		IdempotencyKey: key, RequestID: requestID(r.Context()),
	})
	clear(body.Credentials)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	w.Header().Set("ETag", quoteVersion(result.Revision))
	writeJSONStatus(w, http.StatusCreated, result)
}

func (s *Server) handleUpdatePlatformDNSAccount(w http.ResponseWriter, r *http.Request) {
	principal, request, ok := s.platformDNSAccountTarget(w, r)
	if !ok {
		return
	}
	var body platformDNSAccountRequest
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeAPIError(w, r, http.StatusBadRequest, "invalid_request", "request body is invalid")
		return
	}
	if body.IsDefault != nil {
		if !*body.IsDefault || body.Name != "" || body.ProviderType != "" || body.Credentials != nil {
			s.writeAPIError(w, r, http.StatusBadRequest, "validation_error", "default selection must name only is_default=true")
			return
		}
		result, err := s.dnsacme.SetDefaultPlatformAccount(r.Context(), dnsActor(principal), request)
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		w.Header().Set("ETag", quoteVersion(result.Revision))
		writeJSON(w, http.StatusOK, result)
		return
	}
	request.Name, request.ProviderType, request.Credentials = body.Name, body.ProviderType, body.Credentials
	result, err := s.dnsacme.SavePlatformAccount(r.Context(), dnsActor(principal), request)
	clear(body.Credentials)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	w.Header().Set("ETag", quoteVersion(result.Revision))
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleDeletePlatformDNSAccount(w http.ResponseWriter, r *http.Request) {
	principal, request, ok := s.platformDNSAccountTarget(w, r)
	if !ok {
		return
	}
	if err := s.dnsacme.DeletePlatformAccount(r.Context(), dnsActor(principal), request); err != nil {
		s.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleTestPlatformDNSAccount is 连接测试 of an additional account (read-only).
func (s *Server) handleTestPlatformDNSAccount(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requirePermission(w, r, "dns.manage")
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		s.writeAPIError(w, r, http.StatusBadRequest, "validation_error", "account ID must be a UUID")
		return
	}
	var body struct {
		ProviderType string            `json:"provider_type"`
		Credentials  map[string]string `json:"credentials,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeAPIError(w, r, http.StatusBadRequest, "invalid_request", "request body is invalid")
		return
	}
	result, err := s.dnsacme.TestPlatformAccount(r.Context(), dnsActor(principal), id, body.ProviderType, body.Credentials)
	clear(body.Credentials)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) platformDNSAccountTarget(w http.ResponseWriter, r *http.Request) (principalOut identity.Principal,
	request dnsacme.PlatformAccountRequest, ok bool) {
	principal, ok := s.requirePermission(w, r, "dns.manage")
	if !ok {
		return identity.Principal{}, request, false
	}
	key, ok := s.idempotencyKey(w, r)
	if !ok {
		return identity.Principal{}, request, false
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		s.writeAPIError(w, r, http.StatusBadRequest, "validation_error", "account ID must be a UUID")
		return identity.Principal{}, request, false
	}
	version, err := parseIfMatch(r.Header.Get("If-Match"))
	if err != nil {
		s.writeAPIError(w, r, http.StatusBadRequest, "validation_error", "If-Match must contain a quoted positive version")
		return identity.Principal{}, request, false
	}
	return principal, dnsacme.PlatformAccountRequest{ID: id, ExpectedRevision: version, IdempotencyKey: key,
		RequestID: requestID(r.Context())}, true
}
