-- 707（前驱 706_community_l2_platform_default）。
-- 回源协议增加 gRPC：site_origin_pools.origin_scheme 加 'grpc'、'grpcs'。
--   grpc 与 http 一样只用池级 http_port（https_port 固定 443，不带 TLS 设置）；
--   grpcs 与 https 一样只用 https_port（http_port 固定 80），SNI/信任同 https。
-- 其余组合（跟随端口、搜索引擎回源、跟随跳转、自定义 CA、需 HTTPS+HTTP/2 访问）由主控写入时校验
-- （site/origin_grpc.go），发布需节点能力 SITE_ORIGIN_GRPC（93）。
-- 错误码：头检查 P7070，down 头检查 P7071，down 有 gRPC 回源池拒绝 P7072。
LOCK TABLE schema_migrations, site_origin_pools IN ACCESS EXCLUSIVE MODE;

DO $migration_707_up$
BEGIN
    IF (SELECT count(*) FROM schema_migrations) <> 706 OR
       (SELECT max(version) FROM schema_migrations) <> 706 OR NOT EXISTS (
        SELECT 1 FROM schema_migrations WHERE version=706 AND
        migration_id='706_community_l2_platform_default' AND integrity_state='verified' AND
        metadata_recorded_at IS NOT NULL AND applied_at IS NOT NULL
       ) OR NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
        WHERE conrelid='site_origin_pools'::regclass AND conname='site_origin_pools_origin_scheme_check'
       ) OR NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
        WHERE conrelid='site_origin_pools'::regclass AND conname='site_origin_pools_ports_494'
       ) THEN
        RAISE EXCEPTION 'migration 707 requires the exact verified 706 release head' USING ERRCODE='P7070';
    END IF;
END;
$migration_707_up$;

ALTER TABLE site_origin_pools
    DROP CONSTRAINT site_origin_pools_origin_scheme_check,
    ADD CONSTRAINT site_origin_pools_origin_scheme_check
        CHECK (origin_scheme IN ('http', 'https', 'follow', 'grpc', 'grpcs')),
    DROP CONSTRAINT site_origin_pools_ports_494,
    ADD CONSTRAINT site_origin_pools_ports_494 CHECK (
        (origin_scheme NOT IN ('http', 'grpc') OR (tls_sni IS NULL AND tls_trust = 'system' AND https_port = 443)) AND
        (origin_scheme NOT IN ('https', 'grpcs') OR http_port = 80) AND
        (origin_scheme <> 'follow' OR NOT follow_port OR (http_port = 80 AND https_port = 443)) AND
        (origin_scheme NOT IN ('grpc', 'grpcs') OR NOT follow_port)
    );
