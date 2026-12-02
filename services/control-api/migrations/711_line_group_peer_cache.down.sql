LOCK TABLE schema_migrations IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
 IF (SELECT count(*) FROM schema_migrations)<>711 OR
    (SELECT max(version) FROM schema_migrations)<>711 OR
    NOT EXISTS(SELECT 1 FROM schema_migrations WHERE version=711 AND
      migration_id='711_line_group_peer_cache' AND integrity_state='verified' AND
      metadata_recorded_at IS NOT NULL AND applied_at IS NOT NULL) THEN
  RAISE EXCEPTION 'line group peer cache rollback requires verified migration 711' USING ERRCODE='P7111';
 END IF;
 IF EXISTS(SELECT 1 FROM node_line_group_peer_cache WHERE enabled) THEN
  RAISE EXCEPTION 'turn off node peer cache on every line group before rollback' USING ERRCODE='P7111';
 END IF;
END $$;
DELETE FROM node_scheduling_write_requests WHERE operation='node_scheduling.group.peer_cache';
ALTER TABLE node_scheduling_write_requests
 DROP CONSTRAINT node_scheduling_write_requests_operation_check,
 ADD CONSTRAINT node_scheduling_write_requests_operation_check CHECK (operation IN (
  'node_scheduling.group.put',
  'node_scheduling.group.create',
  'node_scheduling.group.update',
  'node_scheduling.group.rollback',
  'node_scheduling.group.delete',
  'node_scheduling.target_snapshot.create',
  'node_scheduling.group.platform_default',
  'node_scheduling.group.smart_schedule'
 ));
DROP TABLE node_line_group_peer_cache;
DROP FUNCTION line_group_peer_cache_revision_711();
