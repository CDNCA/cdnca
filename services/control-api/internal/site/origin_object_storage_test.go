package site

import (
	"errors"
	"testing"
)

func TestObjectStorageHost(t *testing.T) {
	for _, item := range []struct {
		storage   OriginObjectStorage
		host, err string
	}{
		{OriginObjectStorage{Provider: StorageAliyunOSS, Region: "cn-hangzhou", Bucket: "assets"}, "assets.oss-cn-hangzhou.aliyuncs.com", ""},
		{OriginObjectStorage{Provider: StorageTencentCOS, Region: "ap-guangzhou", Bucket: "assets-1250000000"}, "assets-1250000000.cos.ap-guangzhou.myqcloud.com", ""},
		{OriginObjectStorage{Provider: StorageAWSS3, Region: "us-east-1", Bucket: "assets"}, "assets.s3.us-east-1.amazonaws.com", ""},
		{OriginObjectStorage{Provider: StorageS3Compatible, Endpoint: "s3.example.com", Region: "auto", Bucket: "assets"}, "assets.s3.example.com", ""},
		{OriginObjectStorage{Provider: StorageAliyunOSS, Endpoint: "oss-cn-beijing.aliyuncs.com", Region: "cn-hangzhou", Bucket: "assets"}, "", "endpoint region_mismatch"},
		{OriginObjectStorage{Provider: StorageS3Compatible, Region: "auto", Bucket: "assets"}, "", "endpoint required"},
		{OriginObjectStorage{Provider: StorageS3Compatible, Endpoint: "https://s3.example.com", Region: "auto", Bucket: "assets"}, "", "endpoint invalid"},
		{OriginObjectStorage{Provider: StorageS3Compatible, Endpoint: "localhost", Region: "auto", Bucket: "assets"}, "", "endpoint invalid"},
		{OriginObjectStorage{Provider: StorageAWSS3, Region: "us-east-1", Bucket: "with.dot"}, "", "bucket invalid"},
		{OriginObjectStorage{Provider: StorageAWSS3, Region: "us-east-1", Bucket: "ab"}, "", "bucket invalid"},
		{OriginObjectStorage{Provider: StorageAliyunOSS, Region: "cn-hangzhou"}, "", "bucket required"},
		// the 对象存储 card's empty form (126, 12-02): the region is the first field asked for
		{OriginObjectStorage{Provider: StorageAliyunOSS}, "", "region required"},
		{OriginObjectStorage{Provider: StorageAliyunOSS, Region: "cn hangzhou", Bucket: "assets"}, "", "region invalid"},
		{OriginObjectStorage{Region: "us", Bucket: "assets"}, "", "provider required"},
		{OriginObjectStorage{Provider: "gcs", Region: "us", Bucket: "assets"}, "", "provider invalid"},
	} {
		host, _, err := objectStorageHost(item.storage)
		var field *ObjectStorageFieldError
		if item.err == "" && (err != nil || host != item.host) || item.err != "" && (!errors.Is(err, ErrObjectStorageInvalid) ||
			!errors.As(err, &field) || field.Field+" "+field.Reason != "object_storage."+item.err) {
			t.Fatalf("%+v: %q %v, want %s", item.storage, host, err, item.err)
		}
	}
}

// A refused bucket says which field and why (API error.details).
func TestApplyObjectStorageNamesTheField(t *testing.T) {
	bucket := func(change func(*OriginObjectStorage)) *OriginObjectStorage {
		storage := &OriginObjectStorage{Provider: StorageAWSS3, Region: "us-east-1", Bucket: "assets", Private: true,
			AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret"}
		change(storage)
		return storage
	}
	for _, item := range []struct {
		storage *OriginObjectStorage
		want    string
	}{
		{nil, "object_storage required"},
		{bucket(func(s *OriginObjectStorage) { s.Private = false }), "object_storage.access_key_id not_private"},
		{bucket(func(s *OriginObjectStorage) { s.AccessKeyID = "" }), "object_storage.access_key_id required"},
		{bucket(func(s *OriginObjectStorage) { s.SecretAccessKey = "" }), "object_storage.secret_access_key required"},
		{bucket(func(s *OriginObjectStorage) { s.SecretAccessKey = "has space" }), "object_storage.secret_access_key invalid"},
		{bucket(func(s *OriginObjectStorage) { s.Bucket = "  " }), "object_storage.bucket required"},
	} {
		pool := OriginPool{OriginType: OriginTypeObjectStorage, ObjectStorage: item.storage}
		_, err := applyObjectStorage(&pool)
		var field *ObjectStorageFieldError
		if !errors.Is(err, ErrObjectStorageInvalid) || !errors.As(err, &field) || field.Field+" "+field.Reason != item.want {
			t.Fatalf("%+v: %v, want %s", item.storage, err, item.want)
		}
	}
}

// The bucket becomes the pool's only origin; the key leaves the pool.
func TestApplyObjectStorage(t *testing.T) {
	pool := OriginPool{OriginType: OriginTypeObjectStorage, BalanceMethod: BalanceHash, HashKey: "$uri",
		Origins: []Origin{{Host: "192.0.2.1", Port: 80, Weight: 1, Enabled: true}},
		ObjectStorage: &OriginObjectStorage{Provider: StorageAWSS3, Region: "us-east-1", Bucket: "assets", Private: true,
			AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret"}}
	keys, err := applyObjectStorage(&pool)
	if err != nil || keys == nil || keys.AccessKeyID != "AKIDEXAMPLE" {
		t.Fatalf("keys %+v err %v", keys, err)
	}
	if len(pool.Origins) != 1 || pool.Origins[0].Host != "assets.s3.us-east-1.amazonaws.com" || pool.Origins[0].Port != 443 ||
		pool.Scheme != OriginSchemeHTTPS || pool.RequestHost.Mode != OriginRequestHostOrigin || pool.HashKey != "" ||
		pool.ObjectStorage.AccessKeyID != "" || pool.ObjectStorage.SecretAccessKey != "" {
		t.Fatalf("pool %+v", pool)
	}
	if signing := objectStorageSigning(pool); signing == nil || signing.Host != pool.Origins[0].Host {
		t.Fatalf("signing %+v", signing)
	}
	public := OriginPool{OriginType: OriginTypeObjectStorage, ObjectStorage: &OriginObjectStorage{Provider: StorageAWSS3,
		Region: "us-east-1", Bucket: "assets", AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret"}}
	if _, err := applyObjectStorage(&public); !errors.Is(err, ErrObjectStorageInvalid) {
		t.Fatalf("a key on a public bucket: %v", err)
	}
	server := OriginPool{ObjectStorage: &OriginObjectStorage{}}
	if _, err := applyObjectStorage(&server); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("a bucket on a server origin: %v", err)
	}
}
