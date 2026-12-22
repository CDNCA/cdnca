LOCK TABLE schema_migrations,dns_acme_outbox IN ACCESS EXCLUSIVE MODE;

DO $migration_718_up$
BEGIN
 IF (SELECT count(*) FROM schema_migrations)<>717 OR (SELECT min(version) FROM schema_migrations)<>1 OR
    (SELECT max(version) FROM schema_migrations)<>717 OR NOT EXISTS (
     SELECT 1 FROM schema_migrations WHERE version=717 AND
      migration_id='717_dns_terminal_lookup_recovery' AND
      checksum_sha256='614081492152570f274c230f226d2cd14599572fbb30d2340b21b3bcdef4c122' AND
      down_checksum_sha256='ab11f991dac802e7668472744724f31a24329595d3d47431baee37bf45fc3ff3' AND
      integrity_state='verified' AND metadata_recorded_at IS NOT NULL AND applied_at IS NOT NULL
    ) OR EXISTS (SELECT 1 FROM schema_migrations WHERE integrity_state IS DISTINCT FROM 'verified' OR
      migration_id IS NULL OR checksum_sha256 !~ '^[0-9a-f]{64}$' OR
      down_checksum_sha256 !~ '^[0-9a-f]{64}$' OR metadata_recorded_at IS NULL OR applied_at IS NULL) THEN
  RAISE EXCEPTION 'migration 718 requires the exact verified 717 head' USING ERRCODE='P7180';
 END IF;
END;
$migration_718_up$;

ALTER TABLE dns_acme_outbox
 ADD COLUMN challenge_publish_error_code text CHECK (
  challenge_publish_error_code IS NULL OR challenge_publish_error_code='acme_challenge_publish_failed'),
 ADD COLUMN challenge_publish_error_reason text CHECK (
  challenge_publish_error_reason IS NULL OR (challenge_publish_error_code IS NOT NULL AND
   char_length(challenge_publish_error_reason) BETWEEN 1 AND 512 AND
   challenge_publish_error_reason=btrim(challenge_publish_error_reason) AND
   challenge_publish_error_reason !~ '[[:cntrl:]]')),
 ADD COLUMN challenge_cleanup_error_code text CHECK (
  challenge_cleanup_error_code IS NULL OR challenge_cleanup_error_code='acme_challenge_cleanup_failed'),
 ADD COLUMN challenge_cleanup_error_reason text CHECK (
  challenge_cleanup_error_reason IS NULL OR (challenge_cleanup_error_code IS NOT NULL AND
   char_length(challenge_cleanup_error_reason) BETWEEN 1 AND 512 AND
   challenge_cleanup_error_reason=btrim(challenge_cleanup_error_reason) AND
   challenge_cleanup_error_reason !~ '[[:cntrl:]]'));

-- Old publish reasons may have been written during cleanup settlement and
-- cannot be proven to belong to the publish code. Keep the code, discard that
-- ambiguous detail; new settlements persist each failure phase independently.
ALTER TABLE dns_acme_outbox DISABLE TRIGGER dns_acme_outbox_runtime_048;

UPDATE dns_acme_outbox
 SET challenge_publish_error_code=last_error_code
 WHERE last_error_code='acme_challenge_publish_failed';

UPDATE dns_acme_outbox
 SET challenge_cleanup_error_code=last_error_code,
     challenge_cleanup_error_reason=last_error_reason
 WHERE last_error_code='acme_challenge_cleanup_failed';

ALTER TABLE dns_acme_outbox ENABLE TRIGGER dns_acme_outbox_runtime_048;
