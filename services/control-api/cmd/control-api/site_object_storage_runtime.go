package main

import (
	"context"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/audit"
	"github.com/cdnca/cdnca/services/control-api/internal/edgedeployment"
	"github.com/cdnca/cdnca/services/control-api/internal/edgepublish"
	"github.com/cdnca/cdnca/services/control-api/internal/originauthcontrol"
	"github.com/cdnca/cdnca/services/control-api/internal/originstorage"
	"github.com/cdnca/cdnca/services/control-api/internal/site"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// buildSiteObjectStorageSigner lets a site's private object storage origin
// be signed: its access key becomes an origin authentication
// credential and rule of the site, delivered to the nodes by a system secret
// rollout of the same generator the tenant's 发布到节点 uses (as the market
// leaf's, wireMarketOriginAuthDelivery).
func buildSiteObjectStorageSigner(pool *pgxpool.Pool, service *originauthcontrol.Service, deployments *edgedeployment.Store,
	source edgepublish.OriginAuthProductionSource, producer *edgepublish.OriginAuthArtifactProducer) (site.ObjectStorageSigner, error) {
	if service == nil {
		return nil, nil
	}
	deliverer, err := edgepublish.NewOriginAuthDeliverer(pool, deployments, source, producer, audit.New(pool),
		edgepublish.OriginAuthDelivererConfig{HealthCheck: edgedeployment.HealthCheckPolicy{ActivationTimeout: 30 * time.Second,
			ObservationWindow: 15 * time.Second, RequiredConsecutiveSuccesses: 3}})
	if err != nil {
		return nil, err
	}
	signer, err := originstorage.New(pool, service, func(ctx context.Context, scopeID, ownerID uuid.UUID) error {
		_, err := deliverer.Deliver(ctx, scopeID, ownerID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return signer, nil
}
