-- 709（前驱 708_site_origin_object_storage）。错误码：头检查 P7090，down 头检查与多目录拒绝 P7091。
LOCK TABLE schema_migrations, nodes IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
 IF (SELECT count(*) FROM schema_migrations)<>708 OR
    (SELECT max(version) FROM schema_migrations)<>708 OR
    NOT EXISTS(SELECT 1 FROM schema_migrations WHERE version=708 AND migration_id='708_site_origin_object_storage' AND integrity_state='verified' AND
      metadata_recorded_at IS NOT NULL AND applied_at IS NOT NULL) THEN
  RAISE EXCEPTION 'node cache directories require verified migration 708' USING ERRCODE='P7090';
 END IF;
END $$;

-- 节点设置 > 缓存目录 becomes a list: one directory per
-- disk, limit_gb 0 sized by the node. A node with a cache directory set
-- keeps it as the first entry; cache_directory / cache_limit_gb stay and
-- mirror the first entry for older readers.
ALTER TABLE nodes ALTER COLUMN management_settings SET DEFAULT
    jsonb_set(jsonb_build_object(
        'schema_version', 1, 'sort', 100, 'node_type', 'L1', 'cache_directory', '', 'cache_limit_gb', 0,
        'log_directory', '',
        'ip_location', jsonb_build_object('country', '', 'province', '', 'city', '', 'isp', '', 'country_code', ''),
        'auto_disable', jsonb_build_object('bandwidth_limit', 0, 'bandwidth_unit', 'Mbps', 'traffic_enabled', false,
            'traffic_from_day', 1, 'traffic_from_time', '00:00:00', 'traffic_total_gb', 500,
            'traffic_types', jsonb_build_array('outbound'), 'excluded_interfaces', '', 'disabled_periods', ''),
        'secondary_ips', '[]'::jsonb), '{external_probe}', 'true'::jsonb) || '{"cache_directories": []}'::jsonb;
UPDATE nodes SET management_settings = management_settings || jsonb_build_object('cache_directories',
    CASE WHEN management_settings->>'cache_directory' <> '' THEN
        jsonb_build_array(jsonb_build_object('path', management_settings->>'cache_directory',
            'limit_gb', management_settings->'cache_limit_gb'))
    ELSE '[]'::jsonb END)
WHERE NOT management_settings ? 'cache_directories';
ALTER TABLE nodes ADD CONSTRAINT nodes_management_settings_cache_directories_709_check CHECK (
    jsonb_typeof(management_settings->'cache_directories') = 'array' AND
    jsonb_array_length(management_settings->'cache_directories') <= 16
);
