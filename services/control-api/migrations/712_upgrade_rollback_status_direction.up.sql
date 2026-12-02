-- 712（前驱 711_line_group_peer_cache）：回滚命令的状态元组按命令方向校验。
-- 回滚命令从计划目标版本回到计划当前版本（validRolloutCommand 按此签发），节点上报的 current/previous
-- 也按这个方向（current = 节点实际运行版本）。674 按正向计划校验，回滚成功 rolled_back、回滚失败 failed、
-- 回滚目标已激活的 uncertain 一律被拒（同一函数的证据检查却按回滚方向：active = 回滚制品），
-- 计划因此永远停在 rolling_back。只改这三处元组，其余逐字保留 674。
-- 错误码：头检查 P7120；down 头检查 P7121。
LOCK TABLE schema_migrations IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
 IF (SELECT count(*) FROM schema_migrations)<>711 OR
    (SELECT max(version) FROM schema_migrations)<>711 OR
    NOT EXISTS(SELECT 1 FROM schema_migrations WHERE version=711 AND
      migration_id='711_line_group_peer_cache' AND integrity_state='verified' AND
      metadata_recorded_at IS NOT NULL AND applied_at IS NOT NULL) OR
    to_regprocedure('validate_control_upgrade_status_semantics_105()') IS NULL THEN
  RAISE EXCEPTION 'rollback status direction requires verified migration 711' USING ERRCODE='P7120';
 END IF;
END $$;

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
           (command_row.action='upgrade' AND (
            status_document->>'current_version' IS DISTINCT FROM plan_snapshot->>'CurrentVersion' OR
            status_document->>'previous_version'<>'')) OR
           (command_row.action='rollback' AND (
            status_document->>'current_version' IS DISTINCT FROM plan_snapshot->>'TargetVersion' OR
            status_document->>'previous_version' NOT IN ('',plan_snapshot->>'CurrentVersion'))) OR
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
