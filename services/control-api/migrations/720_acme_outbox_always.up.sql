-- 718 restored the 048 guard as origin-only after its backfill. Block concurrent
-- changes to the guard and outbox writes, while still permitting ordinary reads.
LOCK TABLE schema_migrations,dns_acme_outbox IN SHARE ROW EXCLUSIVE MODE;
DO $repair$
DECLARE
    mode "char";
BEGIN
    IF NOT (SELECT count(*)=719 AND min(version)=1 AND max(version)=719
        AND bool_and(integrity_state IS NOT DISTINCT FROM 'verified' AND migration_id IS NOT NULL
            AND coalesce(checksum_sha256,'') ~ '^[0-9a-f]{64}$' AND coalesce(down_checksum_sha256,'') ~ '^[0-9a-f]{64}$'
            AND metadata_recorded_at IS NOT NULL AND applied_at IS NOT NULL)
        AND count(*) FILTER (WHERE version=719 AND migration_id='719_site_auto_certificate'
            AND checksum_sha256='866a4ee16edc70293972ae7a5a26a117da50c87e9ccb31dd406105bfcd55bf47'
            AND down_checksum_sha256='2fdefb58acd63af64b70cdec348caf8eee3b8560c4f0e2d04d4985fad418b442')=1
        FROM schema_migrations) THEN
        RAISE EXCEPTION 'migration 720 requires the verified 719 head' USING ERRCODE='P7200';
    END IF;

    -- 31 = BEFORE INSERT OR UPDATE OR DELETE FOR EACH ROW, without a filter.
    SELECT tgenabled INTO mode FROM pg_catalog.pg_trigger
      WHERE tgrelid='dns_acme_outbox'::regclass AND tgname='dns_acme_outbox_runtime_048'
        AND tgrelid=to_regclass(format('%I.dns_acme_outbox',current_schema()))
        AND tgfoid=to_regprocedure(format('%I.protect_dns_acme_outbox_048()',current_schema()))
        AND NOT tgisinternal AND tgtype=31 AND tgnargs=0 AND tgattr=''::int2vector AND tgqual IS NULL;
    IF mode IS NULL OR mode NOT IN ('O','A') THEN
        RAISE EXCEPTION 'unexpected ACME outbox runtime guard' USING ERRCODE='P7202';
    END IF;
    IF mode='O' THEN
        ALTER TABLE dns_acme_outbox ENABLE ALWAYS TRIGGER dns_acme_outbox_runtime_048;
    END IF;
END;
$repair$;
