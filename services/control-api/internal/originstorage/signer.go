// Package originstorage signs a site's private object storage origin:
// it keeps the site's origin authentication rule at source position 1 equal
// to the bucket of its 回源设置 (site.OriginObjectStorage), with the access key
// stored as an origin authentication credential (keyring envelope
// encryption), published, and sealed to the nodes as every origin
// authentication secret is (edgepublish.OriginAuthDeliverer). It writes as
// the system on behalf of the site owner, like the market leaf sync
// (originauthcontrol.SetSiteSystem): the caller already authorized the
// site write.
package originstorage

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/cdnca/cdnca/services/control-api/internal/originauthcontrol"
	"github.com/cdnca/cdnca/services/control-api/internal/site"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// CredentialPrefix names the credentials the signer stores
	// ("object-storage <ref>"), Source its audit payloads.
	CredentialPrefix = "object-storage"
	Source           = "site_object_storage"
	actorRef         = "job:site_object_storage"
	sourcePosition   = 1
	// signatureTTL bounds a signature's validity (originauth engine).
	signatureTTL = 900
	// keyLifetime: a static access key does not expire; the credential
	// needs an end, far enough to never be reached in practice.
	keyLifetime = 10 * 365 * 24 * time.Hour
)

// Deliver sends the scope's latest origin authentication publication to its
// nodes (edgepublish.OriginAuthDeliverer.Deliver).
type Deliver func(ctx context.Context, scopeID, ownerID uuid.UUID) error

type Signer struct {
	pool    *pgxpool.Pool
	auth    *originauthcontrol.Service
	deliver Deliver
	now     func() time.Time
}

var _ site.ObjectStorageSigner = (*Signer)(nil)

func New(pool *pgxpool.Pool, auth *originauthcontrol.Service, deliver Deliver) (*Signer, error) {
	if pool == nil || auth == nil {
		return nil, errors.New("originstorage: pool and origin authentication service are required")
	}
	return &Signer{pool: pool, auth: auth, deliver: deliver, now: time.Now}, nil
}

type siteRef struct {
	scopeID, ownerID uuid.UUID
	objectStorage    bool
}

func (signer *Signer) site(ctx context.Context, siteID uuid.UUID) (siteRef, error) {
	var ref siteRef
	err := signer.pool.QueryRow(ctx, `SELECT site.scope_id, site.owner_user_id, pool.origin_type='object_storage'
		FROM sites site JOIN site_origin_pools pool ON pool.site_id=site.id
		WHERE site.id=$1 AND site.deleted_at IS NULL`, siteID).Scan(&ref.scopeID, &ref.ownerID, &ref.objectStorage)
	if errors.Is(err, pgx.ErrNoRows) {
		return siteRef{}, site.ErrNotFound
	}
	return ref, err
}

// rule is the signing rule of want, with key as its current credential.
func (signer *Signer) rule(want site.ObjectStorageSigning, key originauthcontrol.SiteKey) (originauthcontrol.SiteRule, error) {
	rule := originauthcontrol.SiteRule{SourcePosition: sourcePosition, Endpoint: "https://" + want.Host,
		PathPrefix: "/", Region: want.Region, SignatureTTLSeconds: signatureTTL, Current: key}
	switch want.Provider {
	case site.StorageAliyunOSS:
		rule.Provider, rule.Algorithm, rule.Service, rule.Bucket = originauthcontrol.ProviderOSS, originauthcontrol.AlgorithmOSS, "oss", want.Bucket
	case site.StorageTencentCOS:
		rule.Provider, rule.Algorithm, rule.Service = originauthcontrol.ProviderCOS, originauthcontrol.AlgorithmCOS, "cos"
	case site.StorageAWSS3:
		rule.Provider, rule.Algorithm, rule.Service = originauthcontrol.ProviderS3, originauthcontrol.AlgorithmS3, "s3"
	case site.StorageS3Compatible:
		rule.Provider, rule.Algorithm, rule.Service = originauthcontrol.ProviderS3, originauthcontrol.AlgorithmS3, "s3"
		if rule.EgressPolicyReference = signer.auth.EgressPolicyFor(want.Host); rule.EgressPolicyReference == "" {
			return originauthcontrol.SiteRule{}, site.ErrObjectStorageEndpointNotAllowed
		}
	default:
		return originauthcontrol.SiteRule{}, site.ErrObjectStorageInvalid
	}
	return rule, nil
}

func (signer *Signer) newKey(keys *site.ObjectStorageKeys) originauthcontrol.SiteKey {
	now := signer.now().UTC().Truncate(time.Second)
	key := originauthcontrol.SiteKey{RevisionRef: uuid.Must(uuid.NewV7()), NotBefore: now.Add(-time.Minute),
		ExpiresAt: now.Add(keyLifetime)}
	if keys != nil {
		key.Secret = originauthcontrol.CredentialSecret{AccessKeyID: keys.AccessKeyID, SecretAccessKey: keys.SecretAccessKey}
	}
	return key
}

// storedKeyRef is the key ref of the credential the site's latest object
// storage rule names (live or deleted: a key given once is kept for the
// site's bucket until another is given); uuid.Nil when none.
func (signer *Signer) storedKeyRef(ctx context.Context, siteID, scopeID uuid.UUID) (uuid.UUID, error) {
	var name string
	err := signer.pool.QueryRow(ctx, `SELECT credential.name FROM origin_auth_rules identity
		JOIN LATERAL (SELECT current_credential_id FROM origin_auth_rule_revisions latest
			WHERE latest.rule_id=identity.id ORDER BY latest.revision DESC LIMIT 1) revision ON true
		JOIN origin_auth_credentials credential ON credential.id=revision.current_credential_id
		WHERE identity.site_id=$1 AND identity.tenant_scope_id=$2 AND identity.source_position=$3
		  AND credential.tenant_scope_id=$2 AND credential.name LIKE $4
		ORDER BY identity.created_at DESC LIMIT 1`, siteID, scopeID, sourcePosition, CredentialPrefix+" %").Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, nil
	}
	if err != nil {
		return uuid.Nil, err
	}
	ref, err := uuid.Parse(strings.TrimPrefix(name, CredentialPrefix+" "))
	if err != nil {
		return uuid.Nil, nil
	}
	return ref, nil
}

func (signer *Signer) write(ctx context.Context, ref siteRef, siteID uuid.UUID, rules []originauthcontrol.SiteRule,
	prune bool, requestID string) (bool, error) {
	return signer.auth.SetSiteSystem(ctx, originauthcontrol.SystemSiteWrite{ScopeID: ref.scopeID, SiteID: siteID,
		OwnerUserID: ref.ownerID, Rules: rules, PruneOnly: prune, RequestID: requestID, ActorRef: actorRef,
		Source: Source, CredentialPrefix: CredentialPrefix})
}

// Prepare validates want and removes the rules the new pool would break.
func (signer *Signer) Prepare(ctx context.Context, siteID uuid.UUID, want *site.ObjectStorageSigning, keys *site.ObjectStorageKeys) error {
	ref, err := signer.site(ctx, siteID)
	if err != nil {
		return err
	}
	if want == nil {
		if !ref.objectStorage {
			return nil // a server origin's own rules are the tenant's
		}
		_, err := signer.write(ctx, ref, siteID, nil, true, "object-storage-prune-"+siteID.String())
		return mapError(err)
	}
	rule, err := signer.rule(*want, signer.newKey(nil))
	if err != nil {
		return err
	}
	if err := signer.auth.ValidateSiteRule(rule); err != nil {
		return site.ErrObjectStorageInvalid
	}
	if keys == nil {
		stored, err := signer.storedKeyRef(ctx, siteID, ref.scopeID)
		if err != nil {
			return err
		}
		if stored == uuid.Nil {
			return site.ErrObjectStorageCredentialRequired
		}
	}
	_, err = signer.write(ctx, ref, siteID, []originauthcontrol.SiteRule{rule}, true, "object-storage-prune-"+siteID.String())
	return mapError(err)
}

// Apply writes, publishes and delivers want's rule (after the pool write).
func (signer *Signer) Apply(ctx context.Context, siteID uuid.UUID, want *site.ObjectStorageSigning, keys *site.ObjectStorageKeys,
	requestID string) error {
	if want == nil {
		return nil
	}
	ref, err := signer.site(ctx, siteID)
	if err != nil {
		return err
	}
	key := signer.newKey(keys)
	defer originauthcontrol.ClearSiteRules([]originauthcontrol.SiteRule{{Current: key}})
	if keys == nil {
		// the stored credential: found by its name, its secret is not read
		if key.RevisionRef, err = signer.storedKeyRef(ctx, siteID, ref.scopeID); err != nil {
			return err
		}
		if key.RevisionRef == uuid.Nil {
			return site.ErrObjectStorageCredentialRequired
		}
	}
	rule, err := signer.rule(*want, key)
	if err != nil {
		return err
	}
	if _, err := signer.write(ctx, ref, siteID, []originauthcontrol.SiteRule{rule}, false, requestID); err != nil {
		return mapError(err)
	}
	if signer.deliver != nil {
		// the nodes need the secret the site object now names; a failure is
		// retried by the next write or the tenant's 发布到节点
		if err := signer.deliver(ctx, ref.scopeID, ref.ownerID); err != nil {
			slog.WarnContext(ctx, "object storage origin: origin auth delivery failed", "site_id", siteID, "err", err)
		}
	}
	return nil
}

func mapError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, originauthcontrol.ErrValidation), errors.Is(err, originauthcontrol.ErrSystemWrite):
		return fmt.Errorf("%w: %v", site.ErrObjectStorageInvalid, err)
	case errors.Is(err, originauthcontrol.ErrCredentialUnverified):
		return site.ErrObjectStorageCredentialRequired
	case errors.Is(err, originauthcontrol.ErrEncryptionUnavailable):
		return site.ErrObjectStorageSigningUnavailable
	}
	return err
}
