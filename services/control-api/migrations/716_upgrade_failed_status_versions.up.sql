-- Failed status versions follow the bound command's source/target direction.
-- No success evidence or existing status receipt is changed.
LOCK TABLE schema_migrations IN ACCESS EXCLUSIVE MODE;

DO $migration_716_up$
BEGIN
    IF (SELECT count(*) FROM schema_migrations) <> 715 OR
       (SELECT min(version) FROM schema_migrations) <> 1 OR
       (SELECT max(version) FROM schema_migrations) <> 715 OR NOT EXISTS (
        SELECT 1 FROM schema_migrations WHERE version=715
          AND migration_id='715_node_line_endpoint_health_dns'
          AND checksum_sha256='6c3196543965fb61ff66aa669713a9c024b5fac95aa46d18a484959b4ec79568'
          AND down_checksum_sha256='432e25a542b10aa3a562bd1480afe8d2b820683ce28b4fa87fc27d8fb19c219a'
          AND integrity_state='verified'
    ) OR EXISTS (
        SELECT 1 FROM schema_migrations WHERE integrity_state IS DISTINCT FROM 'verified' OR
          migration_id IS NULL OR checksum_sha256 !~ '^[0-9a-f]{64}$' OR
          down_checksum_sha256 !~ '^[0-9a-f]{64}$' OR metadata_recorded_at IS NULL OR applied_at IS NULL
    ) OR to_regprocedure('validate_control_upgrade_status_semantics_105()') IS NULL THEN
        RAISE EXCEPTION 'migration 716 up requires the exact verified 715 release head'
          USING ERRCODE='P7160';
    END IF;
END;
$migration_716_up$;

CREATE OR REPLACE FUNCTION validate_control_upgrade_status_semantics_105()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    command_row control_upgrade_node_commands%ROWTYPE;
    plan_snapshot jsonb;
    status_document jsonb;
    evidence_document jsonb;
    previous_state text;
    rolling_back_document jsonb;
    rollback_trigger_error text;
    installer_transaction_id text;
    target_artifact text;
BEGIN
    SELECT * INTO command_row FROM control_upgrade_node_commands
    WHERE command_id=NEW.command_id FOR SHARE;
    SELECT convert_from(canonical_snapshot_bytes,'UTF8')::jsonb INTO plan_snapshot
    FROM control_upgrade_rollout_plans WHERE id=NEW.plan_id FOR SHARE;
    IF command_row.command_id IS NULL OR plan_snapshot IS NULL THEN
        RAISE EXCEPTION 'invalid upgrade status semantic authority' USING ERRCODE='P9302';
    END IF;
    status_document := convert_from(NEW.status_bytes,'UTF8')::jsonb;
    installer_transaction_id := status_document->>'installer_transaction_id';
    SELECT state INTO previous_state FROM control_upgrade_status_receipts
    WHERE command_id=NEW.command_id ORDER BY status_revision DESC LIMIT 1;

    IF command_row.action='upgrade' AND NEW.state='rolled_back' THEN
        SELECT convert_from(status_bytes,'UTF8')::jsonb INTO rolling_back_document
        FROM control_upgrade_status_receipts
        WHERE command_id=NEW.command_id AND state='rolling_back' AND status_revision<NEW.status_revision
        ORDER BY status_revision DESC LIMIT 1;
        IF rolling_back_document IS NOT NULL THEN
            rollback_trigger_error := rolling_back_document->>'error_code';
            IF rollback_trigger_error='' THEN
                RAISE EXCEPTION 'invalid rolling back trigger error' USING ERRCODE='P9302';
            END IF;
        END IF;
    END IF;

    IF (NEW.state IN ('accepted','claimed') AND (
           status_document->>'current_version'<>'' OR status_document->>'previous_version'<>'' OR
           installer_transaction_id<>'' OR status_document->>'error_code'<>'' OR
           status_document->'alert_required' IS DISTINCT FROM 'false'::jsonb)) OR
       (NEW.state='installing' AND (
           status_document->>'current_version'<>'' OR status_document->>'previous_version'<>'' OR
           installer_transaction_id='' OR status_document->>'error_code'<>'' OR
           status_document->'alert_required' IS DISTINCT FROM 'false'::jsonb)) OR
       (command_row.action='upgrade' AND NEW.state='rolling_back' AND (
           status_document->>'current_version' IS DISTINCT FROM plan_snapshot->>'CurrentVersion' OR
           status_document->>'previous_version' IS DISTINCT FROM plan_snapshot->>'TargetVersion' OR
           installer_transaction_id='' OR status_document->>'error_code'='' OR
           status_document->'alert_required' IS DISTINCT FROM 'false'::jsonb)) OR
       (NEW.state='healthy' AND (
           command_row.action<>'upgrade' OR
           status_document->>'current_version' IS DISTINCT FROM plan_snapshot->>'TargetVersion' OR
           status_document->>'previous_version' IS DISTINCT FROM plan_snapshot->>'CurrentVersion' OR
           installer_transaction_id='' OR status_document->>'error_code'<>'' OR
           status_document->'alert_required' IS DISTINCT FROM 'false'::jsonb)) OR
       (command_row.action='upgrade' AND NEW.state='rolled_back' AND (
           previous_state NOT IN ('rolling_back','uncertain') OR
           status_document->>'current_version' IS DISTINCT FROM plan_snapshot->>'CurrentVersion' OR
           status_document->>'previous_version' IS DISTINCT FROM plan_snapshot->>'TargetVersion' OR
           installer_transaction_id='' OR status_document->>'error_code'='' OR
           (rollback_trigger_error IS NOT NULL AND
            status_document->>'error_code' IS DISTINCT FROM rollback_trigger_error) OR
           status_document->'alert_required' IS DISTINCT FROM 'false'::jsonb)) OR
       (command_row.action='rollback' AND NEW.state='rolled_back' AND (
           previous_state NOT IN ('installing','uncertain') OR
           status_document->>'current_version' IS DISTINCT FROM plan_snapshot->>'CurrentVersion' OR
           status_document->>'previous_version' IS DISTINCT FROM plan_snapshot->>'TargetVersion' OR
           installer_transaction_id='' OR status_document->>'error_code'<>'' OR
           status_document->'alert_required' IS DISTINCT FROM 'false'::jsonb)) OR
       (NEW.state='failed' AND (
           command_row.action NOT IN ('upgrade','rollback') OR
           status_document->>'error_code' IN ('','ROLLBACK_FAILED') OR installer_transaction_id='' OR
           (command_row.action='upgrade' AND NOT (
            (status_document->>'current_version' IS NOT DISTINCT FROM plan_snapshot->>'CurrentVersion' AND
             status_document->>'previous_version' IN ('',plan_snapshot->>'TargetVersion')) OR
            (status_document->>'current_version' IS NOT DISTINCT FROM plan_snapshot->>'TargetVersion' AND
             status_document->>'previous_version' IS NOT DISTINCT FROM plan_snapshot->>'CurrentVersion'))) OR
           (command_row.action='rollback' AND NOT (
            (status_document->>'current_version' IS NOT DISTINCT FROM plan_snapshot->>'TargetVersion' AND
             status_document->>'previous_version' IN ('',plan_snapshot->>'CurrentVersion')) OR
            (status_document->>'current_version' IS NOT DISTINCT FROM plan_snapshot->>'CurrentVersion' AND
             status_document->>'previous_version' IS NOT DISTINCT FROM plan_snapshot->>'TargetVersion'))) OR
           status_document->'alert_required' IS DISTINCT FROM 'true'::jsonb)) OR
       (NEW.state='uncertain' AND (
           installer_transaction_id='' OR status_document->>'error_code'='' OR NOT (
             (status_document->>'current_version'='' AND status_document->>'previous_version'='') OR
             (command_row.action='upgrade' AND
              status_document->>'current_version' IS NOT DISTINCT FROM plan_snapshot->>'TargetVersion' AND
              status_document->>'previous_version' IS NOT DISTINCT FROM plan_snapshot->>'CurrentVersion') OR
             (command_row.action='rollback' AND
              status_document->>'current_version' IS NOT DISTINCT FROM plan_snapshot->>'CurrentVersion' AND
              status_document->>'previous_version' IS NOT DISTINCT FROM plan_snapshot->>'TargetVersion')) OR
           status_document->'alert_required' IS DISTINCT FROM 'true'::jsonb)) THEN
        RAISE EXCEPTION 'invalid upgrade status semantic binding' USING ERRCODE='P9302';
    END IF;

    IF status_document->>'schema'='cdnca.edge.upgrade.status/v2' AND
       NEW.state IN ('healthy','rolled_back') THEN
        evidence_document := status_document->'active_evidence';
        -- 674：同版本重出计划（快照带 CurrentReleaseSequence）没有回滚制品，节点上报的
        -- last known good 是被替换的构建（updater healthGate 传升级前回执的摘要），主控无从得知，
        -- 只要求它不是目标构建；节点本地回滚（rolled_back）时 active 是被替换构建、last known good 是目标构建。
        -- 分成 IF/ELSIF：重出计划的 RollbackSHA256Digest 为空，不能进入跨版本分支的 decode。
        IF plan_snapshot ? 'CurrentReleaseSequence' THEN
            target_artifact := encode(decode(rpad(translate(plan_snapshot->>'SHA256Digest','-_','+/'),44,'='),'base64'),'hex');
            IF (NEW.state='healthy' AND (
                 evidence_document->>'active_artifact_sha256' IS DISTINCT FROM target_artifact OR
                 evidence_document->>'last_known_good_artifact_sha256' IS NOT DISTINCT FROM target_artifact)) OR
               (NEW.state='rolled_back' AND (
                 evidence_document->>'active_artifact_sha256' IS NOT DISTINCT FROM target_artifact OR
                 evidence_document->>'last_known_good_artifact_sha256' IS DISTINCT FROM target_artifact)) THEN
                RAISE EXCEPTION 'upgrade active probe artifact evidence does not match plan'
                    USING ERRCODE='P9302';
            END IF;
        ELSIF (NEW.state='healthy' AND (
             evidence_document->>'active_artifact_sha256' IS DISTINCT FROM encode(decode(
                rpad(translate(plan_snapshot->>'SHA256Digest','-_','+/'),44,'='),'base64'),'hex') OR
             evidence_document->>'last_known_good_artifact_sha256' IS DISTINCT FROM
                encode(decode(rpad(translate(plan_snapshot->>'RollbackSHA256Digest','-_','+/'),44,'='),
                'base64'),'hex'))) OR
           (NEW.state='rolled_back' AND (
             evidence_document->>'active_artifact_sha256' IS DISTINCT FROM
                encode(decode(rpad(translate(plan_snapshot->>'RollbackSHA256Digest','-_','+/'),44,'='),
                'base64'),'hex') OR
             evidence_document->>'last_known_good_artifact_sha256' IS DISTINCT FROM
                encode(decode(rpad(translate(plan_snapshot->>'SHA256Digest','-_','+/'),44,'='),
                'base64'),'hex'))) THEN
            RAISE EXCEPTION 'upgrade active probe artifact evidence does not match plan'
                USING ERRCODE='P9302';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
