-- ALWAYS is the original 048 contract, not a feature to remove on rollback.
LOCK TABLE schema_migrations,dns_acme_outbox IN SHARE ROW EXCLUSIVE MODE;
DO $rollback$
BEGIN
    IF NOT (SELECT count(*)=720 AND min(version)=1 AND max(version)=720
        AND count(*) FILTER (WHERE version=720 AND migration_id='720_acme_outbox_always'
            AND integrity_state='verified' AND metadata_recorded_at IS NOT NULL AND applied_at IS NOT NULL)=1
        FROM schema_migrations) OR NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_trigger
      WHERE tgrelid='dns_acme_outbox'::regclass AND tgname='dns_acme_outbox_runtime_048'
        AND tgrelid=to_regclass(format('%I.dns_acme_outbox',current_schema()))
        AND tgfoid=to_regprocedure(format('%I.protect_dns_acme_outbox_048()',current_schema()))
        AND NOT tgisinternal AND tgtype=31 AND tgnargs=0 AND tgattr=''::int2vector AND tgqual IS NULL
        AND tgenabled='A'
    ) THEN
        RAISE EXCEPTION 'migration 720 rollback requires the verified head and active ACME outbox guard' USING ERRCODE='P7201';
    END IF;
END;
$rollback$;
