-- 708（前驱 707_site_origin_grpc）。
-- 源站类型「对象存储」：site_origin_pools.origin_type（server 普通源站 / object_storage 对象存储）与桶设置。
--   storage_provider：aliyun_oss / tencent_cos / aws_s3 / s3_compatible；
--   storage_endpoint：厂商地域域名（s3_compatible 必填，其余可空，按地域推出）；
--   storage_region / storage_bucket：地域与桶名（COS 桶名含 APPID）；
--   storage_private：私有桶，回源按厂商签名。
-- 对象存储源站的回源池固定为一个 HTTPS 443 源站（桶域名），Host 用源站主机名（主控写入时改写，site/origin_object_storage.go）。
-- 访问密钥不在本表：私有桶的密钥按回源鉴权凭据加密保存（origin_auth_credentials，keyring 信封加密），
-- 签名规则落在源站位置 1（origin_auth_rules），经回源鉴权发布与节点密封快照下发；只写不回显。
-- 错误码：头检查 P7080，down 头检查 P7081，down 有对象存储源站拒绝 P7082。
LOCK TABLE schema_migrations, site_origin_pools IN ACCESS EXCLUSIVE MODE;

DO $migration_708_up$
BEGIN
    IF (SELECT count(*) FROM schema_migrations) <> 707 OR
       (SELECT max(version) FROM schema_migrations) <> 707 OR NOT EXISTS (
        SELECT 1 FROM schema_migrations WHERE version=707 AND
        migration_id='707_site_origin_grpc' AND integrity_state='verified' AND
        metadata_recorded_at IS NOT NULL AND applied_at IS NOT NULL
       ) OR EXISTS (
        SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND
        table_name='site_origin_pools' AND column_name IN ('origin_type', 'storage_provider')
       ) THEN
        RAISE EXCEPTION 'migration 708 requires the exact verified 707 release head' USING ERRCODE='P7080';
    END IF;
END;
$migration_708_up$;

ALTER TABLE site_origin_pools
    ADD COLUMN origin_type text NOT NULL DEFAULT 'server' CHECK (origin_type IN ('server', 'object_storage')),
    ADD COLUMN storage_provider text
        CHECK (storage_provider IN ('aliyun_oss', 'tencent_cos', 'aws_s3', 's3_compatible')),
    ADD COLUMN storage_endpoint text CHECK (storage_endpoint ~ '^[a-z0-9.-]{1,253}$'),
    ADD COLUMN storage_region text CHECK (storage_region ~ '^[a-z0-9-]{1,64}$'),
    ADD COLUMN storage_bucket text CHECK (storage_bucket ~ '^[a-z0-9][a-z0-9.-]{1,62}$'),
    ADD COLUMN storage_private boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT site_origin_pools_object_storage_708 CHECK (
        CASE WHEN origin_type = 'object_storage'
             THEN storage_provider IS NOT NULL AND storage_region IS NOT NULL AND storage_bucket IS NOT NULL AND
                  (storage_provider <> 's3_compatible' OR storage_endpoint IS NOT NULL) AND
                  origin_scheme = 'https' AND NOT follow_port
             ELSE storage_provider IS NULL AND storage_endpoint IS NULL AND storage_region IS NULL AND
                  storage_bucket IS NULL AND NOT storage_private END
    );
