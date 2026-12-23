LOCK TABLE schema_migrations,dns_acme_outbox IN ACCESS EXCLUSIVE MODE;

DO $migration_718_down$
BEGIN
 IF (SELECT count(*) FROM schema_migrations)<>718 OR (SELECT max(version) FROM schema_migrations)<>718 OR
    NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version=718 AND
      migration_id='718_acme_challenge_failure_provenance' AND integrity_state='verified' AND
      metadata_recorded_at IS NOT NULL AND applied_at IS NOT NULL) OR
    EXISTS (SELECT 1 FROM dns_acme_outbox WHERE challenge_publish_error_code IS NOT NULL OR
      challenge_publish_error_reason IS NOT NULL OR challenge_cleanup_error_code IS NOT NULL OR
      challenge_cleanup_error_reason IS NOT NULL) THEN
  RAISE EXCEPTION 'migration 718 down would discard ACME challenge failure provenance' USING ERRCODE='P7181';
 END IF;
END;
$migration_718_down$;

ALTER TABLE dns_acme_outbox
 DROP COLUMN challenge_publish_error_reason,
 DROP COLUMN challenge_publish_error_code,
 DROP COLUMN challenge_cleanup_error_reason,
 DROP COLUMN challenge_cleanup_error_code;
