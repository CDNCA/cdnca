-- 711（ADR 0035）：线路组「节点共享缓存」设置。
-- 独立设置表，不改线路组表与修订表；开关或连接超时变化时推高用这条线路组的各作用域的
-- source_revision，各作用域照常重新发布（环随密钥文档下发）。
LOCK TABLE schema_migrations IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
 IF (SELECT count(*) FROM schema_migrations)<>710 OR
    (SELECT max(version) FROM schema_migrations)<>710 OR
    NOT EXISTS(SELECT 1 FROM schema_migrations WHERE version=710 AND
      migration_id='710_content_blocks' AND integrity_state='verified' AND
      metadata_recorded_at IS NOT NULL AND applied_at IS NOT NULL) THEN
  RAISE EXCEPTION 'line group peer cache requires verified migration 710' USING ERRCODE='P7110';
 END IF;
END $$;

CREATE TABLE node_line_group_peer_cache (
 tenant_scope_id uuid NOT NULL,
 line_group_id uuid NOT NULL,
 enabled boolean NOT NULL DEFAULT false,
 connect_timeout_ms integer NOT NULL DEFAULT 300 CHECK (connect_timeout_ms BETWEEN 50 AND 2000),
 updated_by_user_id uuid REFERENCES users(id),
 updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant_scope_id, line_group_id),
 UNIQUE (line_group_id),
 FOREIGN KEY (tenant_scope_id, line_group_id) REFERENCES node_line_groups(tenant_scope_id, id) ON DELETE CASCADE
);

-- 用这条线路组的网站：网站自己的线路组，或其套餐当前快照的线路组，未选线路组也未绑套餐的网站
-- 由平台默认线路组承担（与 edgepublish.siteServingNodes 的主线路组一致）。
CREATE FUNCTION line_group_peer_cache_revision_711() RETURNS trigger LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE target uuid;
BEGIN
 target:=COALESCE(NEW.line_group_id,OLD.line_group_id);
 IF TG_OP='UPDATE' AND NEW.enabled=OLD.enabled AND NEW.connect_timeout_ms=OLD.connect_timeout_ms THEN RETURN NEW; END IF;
 IF TG_OP='INSERT' AND NOT NEW.enabled THEN RETURN NEW; END IF;
 IF TG_OP='DELETE' AND NOT OLD.enabled THEN RETURN OLD; END IF;
 INSERT INTO edge_configuration_scopes(scope_id,source_revision,updated_at)
 SELECT DISTINCT site.scope_id,1,now() FROM sites site
 LEFT JOIN package_subscriptions subscription ON subscription.tenant_scope_id=site.scope_id
  AND subscription.id=site.package_subscription_id AND subscription.deleted_at IS NULL
 WHERE site.deleted_at IS NULL AND (site.node_group_id=target OR (subscription.id IS NOT NULL AND
  (package_subscription_current_product_snapshot(subscription.id,now())->'spec'->>'node_group_id')::uuid=target) OR
  (site.node_group_id IS NULL AND site.package_subscription_id IS NULL AND EXISTS(SELECT 1 FROM node_line_groups platform_default
   WHERE platform_default.id=target AND platform_default.is_platform_default AND platform_default.deleted_at IS NULL)))
 ON CONFLICT(scope_id) DO UPDATE SET source_revision=edge_configuration_scopes.source_revision+1,updated_at=now();
 RETURN COALESCE(NEW,OLD);
END $$;
CREATE TRIGGER line_group_peer_cache_revision AFTER INSERT OR UPDATE OR DELETE ON node_line_group_peer_cache
 FOR EACH ROW EXECUTE FUNCTION line_group_peer_cache_revision_711();

-- 线路组写请求幂等：640 的列表 + node_scheduling.group.peer_cache。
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
  'node_scheduling.group.smart_schedule',
  'node_scheduling.group.peer_cache'
 ));

REVOKE ALL ON node_line_group_peer_cache FROM PUBLIC,cdnca_plugin_webhook_runtime;
GRANT SELECT,INSERT,UPDATE,DELETE ON node_line_group_peer_cache TO cdnca_control_app,cdnca_control_runtime;
