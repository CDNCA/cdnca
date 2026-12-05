package httpapi

import (
	"errors"
	"net/http"

	"github.com/cdnca/cdnca/services/control-api/internal/identity"
	"github.com/cdnca/cdnca/services/control-api/internal/site"
	"github.com/google/uuid"
)

func (s *Server) handleGetSiteCNAMEOptions(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireSitePermission(w, r, "sites.read")
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil || id == uuid.Nil {
		s.writeAPIError(w, r, http.StatusBadRequest, "validation_error", "site ID must be a UUID")
		return
	}
	options, err := s.sites.GetCNAMEOptions(r.Context(), siteActor(principal), id)
	if err != nil {
		s.writeSiteError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, options)
}

func (s *Server) handleChangeSiteCNAME(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireSiteSessionPermission(w, r, "sites.manage")
	if !ok {
		return
	}
	if err := identity.Authorize(principal, "dns.manage"); err != nil {
		s.writeError(w, r, err)
		return
	}
	key, ok := s.idempotencyKey(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil || id == uuid.Nil {
		s.writeAPIError(w, r, http.StatusBadRequest, "validation_error", "site ID must be a UUID")
		return
	}
	var body struct {
		ExpectedVersion int64  `json:"expected_version"`
		Mode            string `json:"mode"`
		Domain          string `json:"domain"`
		Label           string `json:"label,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeAPIError(w, r, http.StatusBadRequest, "invalid_request", "request body is invalid")
		return
	}
	actor, err := s.siteWriteActor(r, principal)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	result, err := s.sites.ChangeCNAME(r.Context(), actor, site.ChangeCNAMERequest{ID: id, ExpectedRevision: body.ExpectedVersion,
		Mode: body.Mode, Domain: body.Domain, Label: body.Label, IdempotencyKey: key, RequestID: requestID(r.Context())})
	if errors.Is(err, site.ErrCNAMEDomainUnavailable) {
		s.writeAPIError(w, r, http.StatusConflict, "cname_domain_unavailable", "choose an available CNAME domain")
		return
	}
	if err != nil {
		s.writeCNAMELabelError(w, r, err)
		return
	}
	w.Header().Set("ETag", quoteVersion(result.Site.Revision))
	writeJSON(w, http.StatusOK, siteDetail(result.Site))
}
