-- A confirmed not_applied claim may be reclaimed with a new token and cleared
-- recovery window only after the existing strict takeover checks succeed.
LOCK TABLE schema_migrations, dns_reconcile_provider_mutation_claims IN ACCESS EXCLUSIVE MODE;

DO $migration_714_up$
BEGIN
    IF (SELECT count(*) FROM schema_migrations) <> 713 OR
       (SELECT min(version) FROM schema_migrations) <> 1 OR
       (SELECT max(version) FROM schema_migrations) <> 713 OR NOT EXISTS (
        SELECT 1 FROM schema_migrations WHERE version=713
          AND migration_id='713_platform_dns_zone_retirement'
          AND checksum_sha256='69916066c72afe742dd8f6ad892c39e3506a235407cc572aea59281a29b67a0e'
          AND down_checksum_sha256='3de9adb3646d727e999d29df3dc30938d8642a4b884056339f4bc3e3567d0a1f'
          AND integrity_state='verified'
    ) OR EXISTS (
        SELECT 1 FROM schema_migrations WHERE integrity_state IS DISTINCT FROM 'verified' OR
          migration_id IS NULL OR checksum_sha256 !~ '^[0-9a-f]{64}$' OR
          down_checksum_sha256 !~ '^[0-9a-f]{64}$' OR metadata_recorded_at IS NULL OR applied_at IS NULL
    ) OR NOT EXISTS (
        SELECT 1 FROM pg_proc WHERE oid=to_regprocedure('protect_dns_reconcile_provider_mutation_claim_089()')
          AND encode(sha256(convert_to(prosrc,'UTF8')),'hex')='a500a9b0509c2e8b4b1843633f212b9a122cdeea8c9ed68adc138a734121d025'
    ) THEN
        RAISE EXCEPTION 'migration 714 up requires the exact verified 713 claim guard'
          USING ERRCODE='P7140';
    END IF;
END;
$migration_714_up$;

CREATE OR REPLACE FUNCTION protect_dns_reconcile_provider_mutation_claim_089()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    valid_binding boolean;
    takeover boolean;
    renewal boolean;
    renewal_lease timestamptz;
BEGIN
    IF TG_OP IN ('DELETE','TRUNCATE') THEN
        RAISE EXCEPTION 'DNS provider mutation claim facts cannot be deleted or truncated'
            USING ERRCODE = 'P8902';
    END IF;

    SELECT EXISTS (
        SELECT 1
        FROM dns_reconcile_operations operation
        JOIN dns_reconcile_tasks task
          ON task.tenant_id=operation.tenant_id AND task.job_id=operation.job_id
        JOIN access_scopes scope
          ON scope.id=task.tenant_scope_id AND scope.kind='tenant' AND scope.tenant_id=task.tenant_id
        JOIN dns_zones zone
          ON zone.scope_id=task.tenant_scope_id AND zone.id=task.zone_id
        JOIN dns_providers provider
          ON provider.scope_id=zone.scope_id AND provider.id=zone.provider_id
        CROSS JOIN LATERAL dns_reconcile_anchor_507(task.tenant_scope_id,task.site_id,task.stream_id,zone,provider) anchor
        WHERE operation.tenant_id=NEW.tenant_id
          AND operation.client_request_id=NEW.client_request_id
          AND operation.job_id=NEW.job_id
          AND operation.phase=NEW.phase
          AND operation.ordinal=NEW.operation_ordinal
          AND task.site_id IS NOT DISTINCT FROM NEW.site_id AND task.stream_id IS NOT DISTINCT FROM NEW.stream_id
          AND task.zone_id=NEW.zone_id
          AND provider.id=NEW.provider_id
          AND task.provider_mutation_site_revision=NEW.expected_site_revision
          AND task.provider_mutation_site_config_digest=NEW.site_config_digest
          AND anchor.revision=NEW.expected_site_revision
          AND zone.revision=NEW.expected_zone_revision
          AND provider.revision=NEW.expected_provider_revision
          AND dns_reconcile_operation_digest_089(operation.operation)=NEW.operation_digest
          AND anchor.config_digest=NEW.site_config_digest
          AND anchor.authority_digest=NEW.authority_digest
          AND dns_reconcile_provider_config_digest_089(zone,provider)=NEW.provider_config_digest
          AND dns_reconcile_credential_digest_089(provider.credential_key_id,provider.credential_ciphertext)=NEW.credential_digest
    ) INTO valid_binding;
    IF NOT valid_binding THEN
        RAISE EXCEPTION 'invalid DNS provider mutation claim identity or digest'
            USING ERRCODE = 'P8902';
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'claimed' OR NEW.claimed_at IS DISTINCT FROM statement_timestamp() OR
           NEW.lease_expires_at IS DISTINCT FROM statement_timestamp()+interval '2 minutes' OR
           NEW.recovery_not_before IS NOT NULL OR NEW.provider_record_id IS NOT NULL OR
           NEW.final_zone_revision IS NOT NULL OR NEW.finalized_at IS NOT NULL THEN
            RAISE EXCEPTION 'invalid initial DNS provider mutation claim'
                USING ERRCODE = 'P8902';
        END IF;
        RETURN NEW;
    END IF;

    IF ROW(NEW.tenant_id,NEW.client_request_id,NEW.job_id,NEW.phase,NEW.operation_ordinal,
           NEW.site_id,NEW.stream_id,NEW.zone_id,NEW.provider_id,NEW.expected_zone_revision,
           NEW.expected_provider_revision,NEW.expected_site_revision,NEW.site_config_digest,
           NEW.operation_digest,NEW.authority_digest,NEW.provider_config_digest,NEW.credential_digest)
       IS DISTINCT FROM
       ROW(OLD.tenant_id,OLD.client_request_id,OLD.job_id,OLD.phase,OLD.operation_ordinal,
           OLD.site_id,OLD.stream_id,OLD.zone_id,OLD.provider_id,OLD.expected_zone_revision,
           OLD.expected_provider_revision,OLD.expected_site_revision,OLD.site_config_digest,
           OLD.operation_digest,OLD.authority_digest,OLD.provider_config_digest,OLD.credential_digest) THEN
        RAISE EXCEPTION 'DNS provider mutation claim identity and digests are immutable'
            USING ERRCODE = 'P8902';
    END IF;

    IF NEW.provider_request_id IS DISTINCT FROM OLD.provider_request_id THEN
        RAISE EXCEPTION 'DNS provider mutation claim provider request id is immutable'
            USING ERRCODE = 'P8902';
    END IF;

    renewal_lease := GREATEST(OLD.lease_expires_at,statement_timestamp()+interval '17 minutes 30 seconds');
    renewal := OLD.state='claimed' AND NEW.state='claimed' AND NEW.claim_id=OLD.claim_id AND
        NEW.claimed_at=OLD.claimed_at AND OLD.lease_expires_at > statement_timestamp() AND
        NEW.lease_expires_at=renewal_lease AND NEW.provider_record_id IS NULL AND
        NEW.final_zone_revision IS NULL AND NEW.finalized_at IS NULL AND
        NEW.recovery_not_before IS NOT DISTINCT FROM OLD.recovery_not_before;
    IF renewal THEN
        RETURN NEW;
    END IF;

    takeover := OLD.state IN ('claimed','uncertain','not_applied') AND
        NEW.state = CASE WHEN OLD.state='not_applied' THEN 'claimed' ELSE OLD.state END AND
        OLD.lease_expires_at <= statement_timestamp() AND NEW.claim_id <> OLD.claim_id AND
        NEW.lease_expires_at=statement_timestamp()+interval '2 minutes' AND
        NEW.claimed_at=statement_timestamp() AND
        ((OLD.state='not_applied' AND NEW.recovery_not_before IS NULL) OR
         (OLD.state<>'not_applied' AND NEW.recovery_not_before IS NOT DISTINCT FROM OLD.recovery_not_before));
    IF takeover THEN
        IF NEW.state='claimed' AND (NEW.provider_record_id IS NOT NULL OR
           NEW.final_zone_revision IS NOT NULL OR NEW.finalized_at IS NOT NULL) THEN
            RAISE EXCEPTION 'invalid DNS provider mutation claim takeover'
                USING ERRCODE = 'P8902';
        END IF;
        RETURN NEW;
    END IF;

    IF OLD.recovery_not_before IS NOT NULL AND
       NEW.recovery_not_before IS DISTINCT FROM OLD.recovery_not_before THEN
        RAISE EXCEPTION 'DNS provider mutation recovery time is immutable'
            USING ERRCODE = 'P8902';
    END IF;

    IF NEW.claim_id <> OLD.claim_id OR NEW.claimed_at <> OLD.claimed_at OR
       NEW.lease_expires_at > OLD.lease_expires_at THEN
        RAISE EXCEPTION 'invalid DNS provider mutation claim token or lease transition'
            USING ERRCODE = 'P8902';
    END IF;
    IF OLD.state='claimed' AND NEW.state='uncertain' THEN
        IF NEW.recovery_not_before IS NOT NULL OR NEW.provider_request_id IS NULL OR
           NEW.provider_record_id IS NOT NULL OR NEW.final_zone_revision IS NOT NULL OR
           NEW.finalized_at IS NOT NULL THEN
            RAISE EXCEPTION 'DNS provider mutation recovery time must be database assigned'
                USING ERRCODE = 'P8902';
        END IF;
        NEW.recovery_not_before := clock_timestamp() + interval '2 minutes';
        RETURN NEW;
    END IF;
    IF OLD.state='uncertain' AND NEW.state='not_applied' AND
       NOT (OLD.recovery_not_before<=clock_timestamp()) THEN
        RAISE EXCEPTION 'DNS provider mutation recovery window has not elapsed'
            USING ERRCODE = 'P8902';
    END IF;
    IF OLD.state IN ('claimed','uncertain') AND NEW.state='succeeded' AND
       NEW.recovery_not_before IS NOT DISTINCT FROM OLD.recovery_not_before AND
       NEW.provider_request_id IS NOT NULL AND NEW.provider_record_id IS NOT NULL AND
       NEW.final_zone_revision=NEW.expected_zone_revision+1 AND
       NEW.finalized_at>=statement_timestamp() AND NEW.finalized_at<=clock_timestamp() THEN
        RETURN NEW;
    END IF;
    IF OLD.state IN ('claimed','uncertain') AND NEW.state IN ('not_applied','conflict') AND
       NEW.recovery_not_before IS NOT DISTINCT FROM OLD.recovery_not_before AND
       NEW.provider_record_id IS NULL AND NEW.final_zone_revision=NEW.expected_zone_revision AND
       NEW.finalized_at>=statement_timestamp() AND NEW.finalized_at<=clock_timestamp() THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'invalid DNS provider mutation claim transition or finalize'
        USING ERRCODE = 'P8902';
END;
$$;
