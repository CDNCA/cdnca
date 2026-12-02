-- 710（前驱 709_node_cache_directories）。错误码：头检查 P7105，down 头检查与有记录拒绝 P7106（避开 071 的 P7100/P7101）。
LOCK TABLE schema_migrations IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
 IF (SELECT count(*) FROM schema_migrations)<>709 OR
    (SELECT max(version) FROM schema_migrations)<>709 OR
    NOT EXISTS(SELECT 1 FROM schema_migrations WHERE version=709 AND migration_id='709_node_cache_directories' AND
      integrity_state='verified' AND metadata_recorded_at IS NOT NULL AND applied_at IS NOT NULL) THEN
  RAISE EXCEPTION 'content blocks require verified migration 709' USING ERRCODE='P7105';
 END IF;
END $$;

-- 内容封禁: one blocked URL / path of a site, or of the platform
-- (site_id NULL, platform administrators only: an exact URL or URL prefix
-- whose host the publication matches to the sites serving it). match:
-- url = host+path exact, url_prefix = host+path prefix, path / path_prefix =
-- the site's path on any of its names. resource_type narrows the match to
-- images / videos / audio ('' = any). Lifting keeps the row (status lifted)
-- for the record; delete removes it. Either is gone from the next publication.
CREATE TABLE content_blocks (
 id uuid PRIMARY KEY,
 owner_scope_id uuid NOT NULL REFERENCES access_scopes(id),
 site_scope_id uuid,
 site_id uuid,
 match text NOT NULL CHECK (match IN ('url','url_prefix','path','path_prefix')),
 host text NOT NULL DEFAULT '' CHECK (length(host)<=253 AND host=lower(host)),
 -- '*.<parent>' of host: a site serving the wildcard name serves host
 wildcard_host text GENERATED ALWAYS AS (
   CASE WHEN strpos(host,'.')>0 THEN '*.'||substr(host,strpos(host,'.')+1) ELSE '' END) STORED,
 path text NOT NULL CHECK (left(path,1)='/' AND length(path) BETWEEN 1 AND 2048),
 resource_type text NOT NULL DEFAULT '' CHECK (resource_type IN ('','image','video','audio')),
 reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 512),
 status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','lifted')),
 created_by_user_id uuid NOT NULL REFERENCES users(id),
 created_at timestamptz NOT NULL DEFAULT now(),
 lifted_by_user_id uuid REFERENCES users(id),
 lifted_at timestamptz,
 lift_reason text NOT NULL DEFAULT '' CHECK (length(lift_reason)<=512),
 updated_at timestamptz NOT NULL DEFAULT now(),
 FOREIGN KEY (site_scope_id, site_id) REFERENCES sites(scope_id, id) ON DELETE CASCADE,
 CHECK ((site_id IS NULL) = (site_scope_id IS NULL)),
 CHECK ((match IN ('url','url_prefix')) = (host<>'')),
 CHECK (site_id IS NOT NULL OR match IN ('url','url_prefix')),
 CHECK ((status='lifted') = (lifted_at IS NOT NULL))
);
-- one active item per (owner, match, host, path, type)
CREATE UNIQUE INDEX content_blocks_active_710 ON content_blocks
 (COALESCE(site_id,'00000000-0000-0000-0000-000000000000'::uuid), match, host, path, resource_type)
 WHERE status='active';
CREATE INDEX content_blocks_site_710 ON content_blocks(site_scope_id, site_id) WHERE status='active';
CREATE INDEX content_blocks_global_host_710 ON content_blocks(host) WHERE status='active' AND site_id IS NULL;
CREATE INDEX content_blocks_global_wildcard_710 ON content_blocks(wildcard_host) WHERE status='active' AND site_id IS NULL;
CREATE INDEX content_blocks_list_710 ON content_blocks(owner_scope_id, created_at DESC, id DESC);

GRANT SELECT,INSERT,UPDATE,DELETE ON content_blocks TO cdnca_control_app;
GRANT SELECT ON content_blocks TO cdnca_control_runtime;
