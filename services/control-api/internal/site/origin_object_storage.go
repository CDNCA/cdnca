package site

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Object storage origins (migration 708): the site's origin is a bucket
// of Alibaba Cloud OSS, Tencent Cloud COS, Amazon S3 or an S3 compatible
// service. The pool becomes one HTTPS origin on 443, the bucket's
// virtual-hosted domain, with that domain as Host. A private bucket's
// requests are signed by the edge (S3 SigV4, OSS V4, COS): the access key is
// stored and delivered as an origin authentication credential and rule
// (ObjectStorageSigner), never in the pool, and never read back.

const (
	OriginTypeServer        = "server"
	OriginTypeObjectStorage = "object_storage"

	StorageAliyunOSS    = "aliyun_oss"
	StorageTencentCOS   = "tencent_cos"
	StorageAWSS3        = "aws_s3"
	StorageS3Compatible = "s3_compatible"
)

var (
	// ErrObjectStorageInvalid: provider, region, bucket or endpoint is not
	// one the provider serves (API object_storage_invalid).
	ErrObjectStorageInvalid = errors.New("site object storage origin is invalid")
	// ErrObjectStorageCredentialRequired: a private bucket without an
	// access key, given now or stored before (API object_storage_credentials_required).
	ErrObjectStorageCredentialRequired = errors.New("site object storage origin needs an access key")
	// ErrObjectStorageSigningUnavailable: private buckets need the origin
	// authentication runtime (API object_storage_signing_unavailable).
	ErrObjectStorageSigningUnavailable = errors.New("site object storage signing is unavailable")
	// ErrObjectStorageEndpointNotAllowed: an S3 compatible endpoint no
	// configured egress policy allows (API object_storage_endpoint_not_allowed).
	ErrObjectStorageEndpointNotAllowed = errors.New("site object storage endpoint is not allowed")
)

// ObjectStorageFieldError is an ErrObjectStorageInvalid that names the
// bucket field (object_storage.bucket, ...) and why: required, invalid,
// region_mismatch (a provider's endpoint other than the region's) or
// not_private (an access key on a public bucket). The API returns them as
// error.details {field, reason}.
type ObjectStorageFieldError struct {
	Field, Reason string
}

func (e *ObjectStorageFieldError) Error() string {
	return "site object storage origin field " + e.Field + " is " + e.Reason
}
func (e *ObjectStorageFieldError) Unwrap() error { return ErrObjectStorageInvalid }

func storageFieldError(field, reason string) error {
	return &ObjectStorageFieldError{Field: "object_storage." + field, Reason: reason}
}

// storageFieldCheck is required for an empty value, invalid for one the
// pattern refuses, nil otherwise.
func storageFieldCheck(field, value string, pattern *regexp.Regexp) error {
	if value == "" {
		return storageFieldError(field, "required")
	}
	if !pattern.MatchString(value) {
		return storageFieldError(field, "invalid")
	}
	return nil
}

// OriginObjectStorage is the bucket of an object storage origin. AccessKeyID
// and SecretAccessKey are write only (empty on reads; empty in a write keeps
// the stored key); CredentialSet reports a stored key.
type OriginObjectStorage struct {
	Provider        string `json:"provider"`
	Endpoint        string `json:"endpoint,omitempty"`
	Region          string `json:"region"`
	Bucket          string `json:"bucket"`
	Private         bool   `json:"private"`
	AccessKeyID     string `json:"access_key_id,omitempty"`
	SecretAccessKey string `json:"secret_access_key,omitempty"`
	CredentialSet   bool   `json:"credential_set,omitempty"`
}

// ObjectStorageSigning is what a private bucket's signing rule needs.
type ObjectStorageSigning struct {
	Provider, Region, Bucket string
	// Host is the bucket's virtual-hosted domain (the pool's only origin).
	Host string
}

// ObjectStorageKeys is an access key given in a write.
type ObjectStorageKeys struct {
	AccessKeyID, SecretAccessKey string
}

// ObjectStorageSigner keeps a site's signing rule equal to its object
// storage origin (internal/originstorage over originauthcontrol).
// Prepare runs before the pool write: it validates want (nil: the site
// signs nothing for object storage) with keys or the stored key and removes
// the rules the new pool would break; Apply runs after it and writes,
// publishes and delivers the rule.
type ObjectStorageSigner interface {
	Prepare(ctx context.Context, siteID uuid.UUID, want *ObjectStorageSigning, keys *ObjectStorageKeys) error
	Apply(ctx context.Context, siteID uuid.UUID, want *ObjectStorageSigning, keys *ObjectStorageKeys, requestID string) error
}

var (
	storageBucketPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	storageRegionPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$`)
	storageSecretPattern = regexp.MustCompile(`^[\x21-\x7e]{1,512}$`)
)

// objectStorageHost is the bucket's virtual-hosted domain and the stored
// endpoint (the provider's regional domain).
func objectStorageHost(storage OriginObjectStorage) (host, endpoint string, err error) {
	switch storage.Provider {
	case StorageAliyunOSS, StorageTencentCOS, StorageAWSS3, StorageS3Compatible:
	case "":
		return "", "", storageFieldError("provider", "required")
	default:
		return "", "", storageFieldError("provider", "invalid")
	}
	if err := storageFieldCheck("region", storage.Region, storageRegionPattern); err != nil {
		return "", "", err
	}
	if err := storageFieldCheck("bucket", storage.Bucket, storageBucketPattern); err != nil {
		return "", "", err
	}
	switch storage.Provider {
	case StorageAliyunOSS:
		endpoint = "oss-" + storage.Region + ".aliyuncs.com"
	case StorageTencentCOS:
		endpoint = "cos." + storage.Region + ".myqcloud.com"
	case StorageAWSS3:
		endpoint = "s3." + storage.Region + ".amazonaws.com"
	case StorageS3Compatible:
		endpoint = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(storage.Endpoint)), ".")
		if endpoint == "" {
			return "", "", storageFieldError("endpoint", "required")
		}
		if normalized, err := normalizeDomain(endpoint, false); err != nil || normalized != endpoint ||
			!strings.Contains(endpoint, ".") {
			return "", "", storageFieldError("endpoint", "invalid")
		}
		return storage.Bucket + "." + endpoint, endpoint, nil
	}
	// the providers' own domains: a given endpoint must be the region's
	if given := strings.ToLower(strings.TrimSpace(storage.Endpoint)); given != "" && given != endpoint {
		return "", "", storageFieldError("endpoint", "region_mismatch")
	}
	return storage.Bucket + "." + endpoint, endpoint, nil
}

// applyObjectStorage normalizes an object storage pool: one HTTPS origin on
// 443 (the bucket), Host the origin's name, the system CAs; the keys move to
// keys (nil when none given). A server pool carries no bucket.
func applyObjectStorage(pool *OriginPool) (keys *ObjectStorageKeys, err error) {
	switch pool.OriginType {
	case "", OriginTypeServer:
		pool.OriginType = OriginTypeServer
		if pool.ObjectStorage != nil {
			return nil, ErrInvalidInput
		}
		return nil, nil
	case OriginTypeObjectStorage:
	default:
		return nil, ErrInvalidInput
	}
	storage := pool.ObjectStorage
	if storage == nil {
		return nil, &ObjectStorageFieldError{Field: "object_storage", Reason: "required"}
	}
	storage.Provider, storage.Region = strings.TrimSpace(storage.Provider), strings.ToLower(strings.TrimSpace(storage.Region))
	storage.Bucket = strings.ToLower(strings.TrimSpace(storage.Bucket))
	host, endpoint, err := objectStorageHost(*storage)
	if err != nil {
		return nil, err
	}
	storage.Endpoint, storage.CredentialSet = endpoint, false
	if storage.AccessKeyID != "" || storage.SecretAccessKey != "" {
		if !storage.Private {
			return nil, storageFieldError("access_key_id", "not_private")
		}
		if err := storageFieldCheck("access_key_id", storage.AccessKeyID, storageSecretPattern); err != nil {
			return nil, err
		}
		if err := storageFieldCheck("secret_access_key", storage.SecretAccessKey, storageSecretPattern); err != nil {
			return nil, err
		}
		keys = &ObjectStorageKeys{AccessKeyID: storage.AccessKeyID, SecretAccessKey: storage.SecretAccessKey}
	}
	storage.AccessKeyID, storage.SecretAccessKey = "", ""
	on := true
	pool.Origins = []Origin{{Host: host, Port: 443, Weight: 1, Enabled: true}}
	pool.BackupOrigins = nil
	pool.BalanceMethod, pool.FailoverTries, pool.HashKey, pool.Sticky = BalanceRoundRobin, 1, "", nil
	pool.Scheme, pool.HTTPPort, pool.HTTPSPort, pool.FollowPort = OriginSchemeHTTPS, 80, 443, false
	pool.TLS = OriginTLS{Trust: OriginTrustSystem}
	pool.RequestHost = OriginRequestHost{Mode: OriginRequestHostOrigin}
	pool.OriginAuthEnabled = &on
	return keys, nil
}

// objectStorageSigning is the signing rule a normalized pool wants.
func objectStorageSigning(pool OriginPool) *ObjectStorageSigning {
	if pool.OriginType != OriginTypeObjectStorage || pool.ObjectStorage == nil || !pool.ObjectStorage.Private ||
		len(pool.Origins) != 1 {
		return nil
	}
	storage := pool.ObjectStorage
	return &ObjectStorageSigning{Provider: storage.Provider, Region: storage.Region, Bucket: storage.Bucket,
		Host: pool.Origins[0].Host}
}

// updateOriginObjectStorage writes the pool's origin type and bucket (722).
func updateOriginObjectStorage(ctx context.Context, tx pgx.Tx, siteID uuid.UUID, pool OriginPool) error {
	var provider, endpoint, region, bucket *string
	private := false
	originType := OriginTypeServer
	if storage := pool.ObjectStorage; pool.OriginType == OriginTypeObjectStorage && storage != nil {
		originType, private = OriginTypeObjectStorage, storage.Private
		provider, endpoint, region, bucket = &storage.Provider, &storage.Endpoint, &storage.Region, &storage.Bucket
	}
	_, err := tx.Exec(ctx, `UPDATE site_origin_pools SET origin_type=$2, storage_provider=$3, storage_endpoint=$4,
		storage_region=$5, storage_bucket=$6, storage_private=$7 WHERE site_id=$1`,
		siteID, originType, provider, endpoint, region, bucket, private)
	return err
}

// selectOriginObjectStorage fills the pool's origin type and bucket (722).
func selectOriginObjectStorage(ctx context.Context, tx pgx.Tx, siteID uuid.UUID, pool *OriginPool) error {
	var provider, endpoint, region, bucket *string
	var private bool
	if err := tx.QueryRow(ctx, `SELECT origin_type, storage_provider, storage_endpoint, storage_region, storage_bucket,
		storage_private FROM site_origin_pools WHERE site_id=$1`, siteID).Scan(&pool.OriginType, &provider, &endpoint,
		&region, &bucket, &private); err != nil {
		return err
	}
	if pool.OriginType == OriginTypeObjectStorage && provider != nil && region != nil && bucket != nil {
		pool.ObjectStorage = &OriginObjectStorage{Provider: *provider, Region: *region, Bucket: *bucket, Private: private}
		if endpoint != nil {
			pool.ObjectStorage.Endpoint = *endpoint
		}
	}
	return nil
}

// originObjectStorageJSON is the read projection of the pool's bucket
// (site detail): credential_set says a live signing rule holds a key.
const originObjectStorageJSON = `'origin_type', pool.origin_type,
		'object_storage', CASE WHEN pool.origin_type <> 'object_storage' THEN NULL ELSE jsonb_build_object(
			'provider', pool.storage_provider, 'endpoint', COALESCE(pool.storage_endpoint, ''),
			'region', pool.storage_region, 'bucket', pool.storage_bucket, 'private', pool.storage_private,
			'credential_set', EXISTS (SELECT 1 FROM origin_auth_rules identity
				JOIN LATERAL (SELECT enabled, deleted FROM origin_auth_rule_revisions latest
					WHERE latest.rule_id=identity.id ORDER BY latest.revision DESC LIMIT 1) revision ON true
				WHERE identity.site_id=pool.site_id AND identity.source_position=1 AND revision.enabled AND NOT revision.deleted)) END,`
