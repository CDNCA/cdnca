-- 708 回滚：去掉对象存储源站列。已有对象存储源站时拒绝回滚（不静默改成普通源站，签名与 Host 设置会丢）。
LOCK TABLE schema_migrations, site_origin_pools IN ACCESS EXCLUSIVE MODE;

DO $migration_708_down$
BEGIN
    IF (SELECT count(*) FROM schema_migrations) <> 708 OR
       (SELECT max(version) FROM schema_migrations) <> 708 OR NOT EXISTS (
        SELECT 1 FROM schema_migrations WHERE version=708 AND
        migration_id='708_site_origin_object_storage' AND integrity_state='verified' AND
        metadata_recorded_at IS NOT NULL AND applied_at IS NOT NULL
       ) THEN
        RAISE EXCEPTION 'migration 708 down requires the exact verified migration head' USING ERRCODE='P7081';
    END IF;
    IF EXISTS (SELECT 1 FROM site_origin_pools WHERE origin_type = 'object_storage') THEN
        RAISE EXCEPTION 'migration 708 down refuses object storage origins' USING ERRCODE='P7082';
    END IF;
END;
$migration_708_down$;

ALTER TABLE site_origin_pools
    DROP CONSTRAINT site_origin_pools_object_storage_708,
    DROP COLUMN storage_private,
    DROP COLUMN storage_bucket,
    DROP COLUMN storage_region,
    DROP COLUMN storage_endpoint,
    DROP COLUMN storage_provider,
    DROP COLUMN origin_type;
