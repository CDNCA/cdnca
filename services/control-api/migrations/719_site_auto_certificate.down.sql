LOCK TABLE schema_migrations,site_auto_certificate_tasks IN ACCESS EXCLUSIVE MODE;
DO $head$
BEGIN
 IF (SELECT count(*) FROM schema_migrations)<>719 OR (SELECT max(version) FROM schema_migrations)<>719 OR
    NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version=719 AND migration_id='719_site_auto_certificate'
      AND integrity_state='verified' AND metadata_recorded_at IS NOT NULL AND applied_at IS NOT NULL) OR
    EXISTS (SELECT 1 FROM site_auto_certificate_tasks) THEN
  RAISE EXCEPTION 'migration 719 down needs the verified head and an empty site certificate queue' USING ERRCODE='P7191';
 END IF;
END;
$head$;
DROP VIEW site_pending_tls_719;
DROP TABLE site_auto_certificate_tasks;
