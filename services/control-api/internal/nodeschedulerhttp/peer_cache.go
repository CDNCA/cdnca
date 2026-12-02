package nodeschedulerhttp

import (
	"context"
	"net/http"

	"github.com/cdnca/cdnca/services/control-api/internal/nodescheduler"
	"github.com/google/uuid"
)

// peerCacheService is optional so test doubles of Service need not
// implement it (ADR 0035, migration 711).
type peerCacheService interface {
	GetPeerCache(context.Context, nodescheduler.Actor, uuid.UUID) (nodescheduler.PeerCacheSettings, error)
	PutPeerCache(context.Context, nodescheduler.Actor, uuid.UUID, nodescheduler.PeerCacheSettings, string, string) (nodescheduler.PeerCacheSettings, error)
}

type peerCacheBody struct {
	Enabled          *bool `json:"enabled"`
	ConnectTimeoutMS *int  `json:"connect_timeout_ms"`
}

// peerCache: GET/PUT /v1/node-line-groups/{id}/peer-cache.
func (handler *Handler) peerCache(response http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet && request.Method != http.MethodPut {
		handler.methodNotAllowed(response, request, "GET, PUT")
		return
	}
	service, ok := handler.service.(peerCacheService)
	if !ok {
		handler.writeError(response, request, ErrInvalidHandlerConfig)
		return
	}
	groupID, ok := handler.pathUUID(response, request, "id")
	if !ok {
		return
	}
	actor, ok := handler.actor(response, request, request.Method == http.MethodPut)
	if !ok {
		return
	}
	if request.Method == http.MethodPut {
		key, requestID, ok := handler.metadataWithoutRevision(response, request)
		if !ok {
			return
		}
		var body peerCacheBody
		if !handler.decode(response, request, &body) {
			return
		}
		if body.Enabled == nil || body.ConnectTimeoutMS == nil {
			handler.writeError(response, request, ErrInvalidRequest)
			return
		}
		settings, err := service.PutPeerCache(request.Context(), actor, groupID, nodescheduler.PeerCacheSettings{
			Enabled: *body.Enabled, ConnectTimeoutMS: *body.ConnectTimeoutMS,
		}, key, requestID)
		if err != nil {
			handler.writeError(response, request, err)
			return
		}
		handler.writeJSON(response, http.StatusOK, settings)
		return
	}
	settings, err := service.GetPeerCache(request.Context(), actor, groupID)
	if err != nil {
		handler.writeError(response, request, err)
		return
	}
	handler.writeJSON(response, http.StatusOK, settings)
}
