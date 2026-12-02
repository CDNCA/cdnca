LOCK TABLE schema_migrations IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
 IF (SELECT count(*) FROM schema_migrations)<>710 OR
    (SELECT max(version) FROM schema_migrations)<>710 OR
    NOT EXISTS(SELECT 1 FROM schema_migrations WHERE version=710 AND
      migration_id='710_content_blocks' AND integrity_state='verified' AND
      metadata_recorded_at IS NOT NULL AND applied_at IS NOT NULL) THEN
  RAISE EXCEPTION 'content block rollback requires verified migration 710' USING ERRCODE='P7106';
 END IF;
 IF EXISTS(SELECT 1 FROM content_blocks) THEN
  RAISE EXCEPTION 'content block records must be retained' USING ERRCODE='P7106';
 END IF;
END $$;
DROP TABLE content_blocks;
