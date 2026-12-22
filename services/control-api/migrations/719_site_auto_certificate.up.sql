LOCK TABLE schema_migrations IN ACCESS EXCLUSIVE MODE;
DO $head$
BEGIN
 IF (SELECT count(*) FROM schema_migrations)<>718 OR (SELECT min(version) FROM schema_migrations)<>1 OR
    (SELECT max(version) FROM schema_migrations)<>718 OR NOT EXISTS (
     SELECT 1 FROM schema_migrations WHERE version=718 AND migration_id='718_acme_challenge_failure_provenance'
      AND checksum_sha256='93a6798c60069fdb17c2106ed399ccb5befe9a747ecaf42957ce2106b7609cff'
      AND down_checksum_sha256='c7ebdd1338d6949117873dc3158975376ba11c8d13b9fcd326bc0c9892341312'
    ) OR EXISTS (SELECT 1 FROM schema_migrations WHERE integrity_state IS DISTINCT FROM 'verified' OR
      migration_id IS NULL OR checksum_sha256 !~ '^[0-9a-f]{64}$' OR down_checksum_sha256 !~ '^[0-9a-f]{64}$' OR
      metadata_recorded_at IS NULL OR applied_at IS NULL) THEN
  RAISE EXCEPTION 'migration 719 requires the verified 718 head' USING ERRCODE='P7190';
 END IF;
END;
$head$;

-- A generation is one explicit request, not an authorization token. Never persist
-- a bearer, DNS secret, upstream diagnostic, or ACME challenge in this queue.
CREATE TABLE site_auto_certificate_tasks (
 scope_id uuid NOT NULL,
 site_id uuid NOT NULL,
 generation uuid NOT NULL UNIQUE,
 site_revision bigint NOT NULL CHECK (site_revision>0),
 actor_user_id uuid NOT NULL,
 actor_session_id uuid REFERENCES auth_sessions(id) ON DELETE SET NULL,
 actor_revision bigint NOT NULL CHECK (actor_revision>0),
 tenant_revision bigint NOT NULL CHECK (tenant_revision>0),
 domains text[] NOT NULL CHECK (cardinality(domains) BETWEEN 1 AND 100),
 base_domains text[] NOT NULL CHECK (cardinality(base_domains)<=100),
 base_https boolean NOT NULL,
 base_binding_revision bigint NOT NULL CHECK (base_binding_revision>=0),
 expected_binding_revision bigint NOT NULL CHECK (expected_binding_revision>=base_binding_revision),
 order_id uuid,
 state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','issuing','publishing','ready','failed')),
 failure_code text CHECK (failure_code ~ '^[a-z0-9_]{1,80}$'),
 next_check_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
 deadline_at timestamptz NOT NULL DEFAULT transaction_timestamp()+interval '2 hours',
 lease_id uuid,
 PRIMARY KEY (scope_id,site_id),
 FOREIGN KEY (scope_id,site_id) REFERENCES sites(scope_id,id) ON DELETE CASCADE,
 FOREIGN KEY (scope_id,actor_user_id) REFERENCES memberships(scope_id,user_id) ON DELETE RESTRICT,
 FOREIGN KEY (scope_id,order_id) REFERENCES certificate_orders(scope_id,id) ON DELETE RESTRICT,
 CHECK ((state='failed')=(failure_code IS NOT NULL)),
 CHECK (state<>'issuing' OR order_id IS NOT NULL)
);
CREATE INDEX site_auto_certificate_due_719 ON site_auto_certificate_tasks(next_check_at,site_id)
 WHERE state IN ('queued','issuing','publishing');

-- A new binding is not usable until the existing per-node publication settled.
-- Read the same fact that triggers the scope republication, even if the task
-- poller has not yet observed it. Manual repair may also release the gate.
CREATE VIEW site_pending_tls_719 AS
 SELECT t.scope_id,t.site_id,t.base_domains,t.base_https,t.base_binding_revision
 FROM site_auto_certificate_tasks t
 LEFT JOIN LATERAL (
   SELECT sequence,action,is_default FROM certificate_site_binding_facts b
    WHERE b.tenant_scope_id=t.scope_id AND b.site_id=t.site_id ORDER BY sequence DESC LIMIT 1
 ) latest ON true
 WHERE t.state<>'ready' AND NOT COALESCE((latest.sequence>t.base_binding_revision AND latest.action='bind'
   AND latest.is_default AND (SELECT f.state='succeeded' FROM certificate_publication_intent_state_facts f
     WHERE f.tenant_scope_id=t.scope_id AND f.site_id=t.site_id AND f.binding_revision=latest.sequence
     ORDER BY f.sequence DESC LIMIT 1)),false);
