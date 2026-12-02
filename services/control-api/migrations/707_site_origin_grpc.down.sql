-- 707 回滚：origin_scheme 去掉 grpc/grpcs。已有 gRPC 回源池时拒绝回滚（不静默改成 HTTP，否则 gRPC 调用全部失败）。
LOCK TABLE schema_migrations, site_origin_pools IN ACCESS EXCLUSIVE MODE;

DO $migration_707_down$
BEGIN
    IF (SELECT count(*) FROM schema_migrations) <> 707 OR
       (SELECT max(version) FROM schema_migrations) <> 707 OR NOT EXISTS (
        SELECT 1 FROM schema_migrations WHERE version=707 AND
        migration_id='707_site_origin_grpc' AND integrity_state='verified' AND
        metadata_recorded_at IS NOT NULL AND applied_at IS NOT NULL
       ) THEN
        RAISE EXCEPTION 'migration 707 down requires the exact verified migration head' USING ERRCODE='P7071';
    END IF;
    IF EXISTS (SELECT 1 FROM site_origin_pools WHERE origin_scheme IN ('grpc', 'grpcs')) THEN
        RAISE EXCEPTION 'migration 707 down refuses gRPC origin pools' USING ERRCODE='P7072';
    END IF;
END;
$migration_707_down$;

ALTER TABLE site_origin_pools
    DROP CONSTRAINT site_origin_pools_ports_494,
    ADD CONSTRAINT site_origin_pools_ports_494 CHECK (
        (origin_scheme <> 'http' OR (tls_sni IS NULL AND tls_trust = 'system' AND https_port = 443)) AND
        (origin_scheme <> 'https' OR http_port = 80) AND
        (origin_scheme <> 'follow' OR NOT follow_port OR (http_port = 80 AND https_port = 443))
    ),
    DROP CONSTRAINT site_origin_pools_origin_scheme_check,
    ADD CONSTRAINT site_origin_pools_origin_scheme_check CHECK (origin_scheme IN ('http', 'https', 'follow'));
