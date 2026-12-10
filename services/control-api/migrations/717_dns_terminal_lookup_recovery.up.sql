LOCK TABLE schema_migrations IN ACCESS EXCLUSIVE MODE;
DO $migration_717_up$
BEGIN
 IF (SELECT count(*) FROM schema_migrations)<>716 OR
    (SELECT min(version) FROM schema_migrations)<>1 OR
    (SELECT max(version) FROM schema_migrations)<>716 OR NOT EXISTS (
      SELECT 1 FROM schema_migrations WHERE version=716
       AND migration_id='716_upgrade_failed_status_versions'
       AND checksum_sha256='bf577ac984708bb77db3048b503bb862efe181fc6690496fbb63b1d843d184ee'
       AND down_checksum_sha256='9137df44ac7097014ebbaa8a272572433d4f333ef4d281f147ee66d59e69877d'
       AND integrity_state='verified') OR EXISTS (
      SELECT 1 FROM schema_migrations WHERE integrity_state IS DISTINCT FROM 'verified'
    ) THEN
   RAISE EXCEPTION 'migration 717 up requires the exact verified 716 release head' USING ERRCODE='P7170';
 END IF;
END;
$migration_717_up$;

-- A consumed continuation permits observation of a later unknown write, never another grant.
CREATE FUNCTION dns_reconcile_terminal_lookup_717(claim dns_reconcile_provider_mutation_claims)
RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT claim.phase='apply' AND claim.state='uncertain'
   AND claim.lease_expires_at<=clock_timestamp() AND claim.recovery_not_before<=clock_timestamp()
   AND EXISTS (
     SELECT 1 FROM background_jobs job
     JOIN dns_reconcile_provider_recovery_continuations continuation
       ON continuation.tenant_id=job.tenant_id AND continuation.job_id=job.id
     JOIN LATERAL (
       SELECT event.status,event.result_snapshot FROM dns_reconcile_task_events event
       WHERE event.tenant_id=job.tenant_id AND event.job_id=job.id
       ORDER BY event.event_sequence DESC LIMIT 1
     ) latest ON true
     WHERE job.tenant_id=claim.tenant_id AND job.id=claim.job_id AND job.kind='dns_reconcile'
       AND job.state IN ('failed','partial_failed') AND job.attempt=job.max_attempts
       AND job.attempt=continuation.continuation_attempt
       AND continuation.consumed_at IS NOT NULL
       AND (continuation.client_request_id<>claim.client_request_id OR continuation.claim_id<>claim.claim_id)
       AND latest.status IN ('applying','propagating','failed')
       AND latest.result_snapshot->>'ErrorClass'='transient'
       AND latest.result_snapshot->>'ErrorCode' IN ('provider_recovery_pending','provider_recovery_persistence_failed')
       AND latest.result_snapshot->'Operations'->(claim.operation_ordinal-1)->>'ClientRequestID'=claim.client_request_id
       AND (
         (latest.result_snapshot->'Operations'->(claim.operation_ordinal-1)->>'Status'='transient_failed'
           AND latest.result_snapshot->'Operations'->(claim.operation_ordinal-1)->>'ErrorClass'='transient'
           AND latest.result_snapshot->'Operations'->(claim.operation_ordinal-1)->>'ErrorCode'=latest.result_snapshot->>'ErrorCode')
         OR (latest.result_snapshot->'Operations'->(claim.operation_ordinal-1)->>'Status'='running'
           AND COALESCE(latest.result_snapshot->'Operations'->(claim.operation_ordinal-1)->>'ErrorClass','')=''
           AND COALESCE(latest.result_snapshot->'Operations'->(claim.operation_ordinal-1)->>'ErrorCode','')='')
       )
   )
$$;

CREATE OR REPLACE FUNCTION protect_dns_reconcile_provider_recovery_lease_089()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP IN ('DELETE','TRUNCATE') THEN
        RAISE EXCEPTION 'DNS provider recovery lease facts cannot be deleted or truncated'
            USING ERRCODE = 'P8902';
    END IF;
    IF TG_OP='INSERT' THEN
        IF NEW.recovery_lease_id IS NULL OR NEW.state<>'active' OR NEW.released_at IS NOT NULL OR
           NOT EXISTS (
               SELECT 1
               FROM dns_reconcile_provider_mutation_claims claim
               LEFT JOIN dns_reconcile_provider_recovery_continuations continuation
                 ON continuation.tenant_id=claim.tenant_id AND continuation.job_id=claim.job_id
               WHERE claim.tenant_id=NEW.tenant_id
                 AND claim.client_request_id=NEW.client_request_id
                 AND claim.claim_id=NEW.claim_id AND claim.job_id=NEW.job_id
                 AND (continuation.tenant_id IS NULL OR dns_reconcile_terminal_lookup_717(claim))
                 AND ((claim.state='uncertain' AND
                       claim.recovery_not_before<=clock_timestamp() AND
                       claim.lease_expires_at<=clock_timestamp()) OR
                      claim.state IN ('succeeded','not_applied','conflict'))
           ) THEN
            RAISE EXCEPTION 'invalid DNS provider recovery lease binding'
                USING ERRCODE = 'P8902';
        END IF;
        NEW.claimed_at:=statement_timestamp();
        NEW.lease_expires_at:=statement_timestamp()+interval '16 minutes';
        RETURN NEW;
    END IF;
    IF ROW(NEW.tenant_id,NEW.client_request_id,NEW.claim_id,NEW.job_id,
           NEW.recovery_lease_id,NEW.lease_expires_at,NEW.claimed_at)
       IS DISTINCT FROM
       ROW(OLD.tenant_id,OLD.client_request_id,OLD.claim_id,OLD.job_id,
           OLD.recovery_lease_id,OLD.lease_expires_at,OLD.claimed_at) OR
       OLD.state<>'active' OR NEW.state NOT IN ('released','expired') OR
       NEW.released_at IS NOT NULL OR
       (NEW.state='expired' AND OLD.lease_expires_at>clock_timestamp()) THEN
        RAISE EXCEPTION 'invalid DNS provider recovery lease transition'
            USING ERRCODE = 'P8902';
    END IF;
    NEW.released_at:=clock_timestamp();
    RETURN NEW;
END;
$$;
