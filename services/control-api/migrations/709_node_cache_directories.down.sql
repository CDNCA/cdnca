LOCK TABLE schema_migrations, nodes IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
 IF (SELECT count(*) FROM schema_migrations)<>709 OR
    (SELECT max(version) FROM schema_migrations)<>709 OR
    NOT EXISTS(SELECT 1 FROM schema_migrations WHERE version=709 AND
      migration_id='709_node_cache_directories' AND integrity_state='verified' AND
      metadata_recorded_at IS NOT NULL AND applied_at IS NOT NULL) THEN
  RAISE EXCEPTION 'node cache directories rollback requires verified migration 709' USING ERRCODE='P7091';
 END IF;
 -- a second cache directory has no place in the single fields: keep it
 IF EXISTS(SELECT 1 FROM nodes WHERE jsonb_array_length(management_settings->'cache_directories') > 1) THEN
  RAISE EXCEPTION 'nodes with more than one cache directory must be reduced to one first' USING ERRCODE='P7091';
 END IF;
END $$;

ALTER TABLE nodes DROP CONSTRAINT nodes_management_settings_cache_directories_709_check;
ALTER TABLE nodes ALTER COLUMN management_settings SET DEFAULT
    jsonb_set(jsonb_build_object(
        'schema_version', 1, 'sort', 100, 'node_type', 'L1', 'cache_directory', '', 'cache_limit_gb', 0,
        'log_directory', '',
        'ip_location', jsonb_build_object('country', '', 'province', '', 'city', '', 'isp', '', 'country_code', ''),
        'auto_disable', jsonb_build_object('bandwidth_limit', 0, 'bandwidth_unit', 'Mbps', 'traffic_enabled', false,
            'traffic_from_day', 1, 'traffic_from_time', '00:00:00', 'traffic_total_gb', 500,
            'traffic_types', jsonb_build_array('outbound'), 'excluded_interfaces', '', 'disabled_periods', ''),
        'secondary_ips', '[]'::jsonb), '{external_probe}', 'true'::jsonb);
UPDATE nodes SET management_settings = management_settings - 'cache_directories';
