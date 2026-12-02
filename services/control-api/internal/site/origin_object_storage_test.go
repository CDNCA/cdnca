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
		{OriginObjectStorage{Provider: StorageAliyunOSS, Endpoint: "oss-cn-beijing.aliyuncs.com", Region: "cn-hangzhou", Bucket: "assets"}, "", "mismatch"},
		{OriginObjectStorage{Provider: StorageS3Compatible, Region: "auto", Bucket: "assets"}, "", "no endpoint"},
		{OriginObjectStorage{Provider: StorageAWSS3, Region: "us-east-1", Bucket: "with.dot"}, "", "dot"},
		{OriginObjectStorage{Provider: "gcs", Region: "us", Bucket: "assets"}, "", "provider"},
	} {
		host, _, err := objectStorageHost(item.storage)
		if item.err == "" && (err != nil || host != item.host) || item.err != "" && !errors.Is(err, ErrObjectStorageInvalid) {
			t.Fatalf("%+v: %q %v", item.storage, host, err)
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
