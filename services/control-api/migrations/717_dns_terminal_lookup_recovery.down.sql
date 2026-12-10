LOCK TABLE schema_migrations IN ACCESS EXCLUSIVE MODE;
DO $migration_717_down$
BEGIN
 IF (SELECT count(*) FROM schema_migrations)<>717 OR (SELECT max(version) FROM schema_migrations)<>717 OR NOT EXISTS (
   SELECT 1 FROM schema_migrations WHERE version=717 AND migration_id='717_dns_terminal_lookup_recovery' AND integrity_state='verified'
 ) OR EXISTS (SELECT 1 FROM dns_reconcile_provider_recovery_leases lease
   JOIN dns_reconcile_provider_recovery_continuations continuation ON continuation.tenant_id=lease.tenant_id AND continuation.job_id=lease.job_id
   WHERE lease.state='active' AND continuation.consumed_at IS NOT NULL) THEN
   RAISE EXCEPTION 'migration 717 down requires verified head and no active terminal lookup' USING ERRCODE='P7170';
 END IF;
END;
$migration_717_down$;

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
                 AND continuation.tenant_id IS NULL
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

DROP FUNCTION dns_reconcile_terminal_lookup_717(dns_reconcile_provider_mutation_claims);
