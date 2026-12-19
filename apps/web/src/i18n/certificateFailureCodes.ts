import type { TFunction } from 'i18next'
import i18n from './index'

// Failure codes certificate orders carry (certificate_orders.failure_code and
// the retry reason from dns_acme_outbox.last_error_code), as produced by
// services/control-api internal/acmeworker (model.go) and acmeruntime.
const zhCN = {
  acme_invalid_input: '证书申请参数无效',
  acme_key_unavailable: '证书密钥暂不可用',
  acme_account_unavailable: '证书签发机构账户暂不可用',
  acme_directory_unavailable: '证书签发机构暂时无法连接',
  acme_rate_limited: '证书签发请求过于频繁，稍后会自动重试',
  acme_order_rejected: '证书签发机构拒绝了该订单',
  acme_order_outcome_uncertain: '证书订单状态暂不确定，正在核对',
  acme_challenge_unavailable: '证书签发机构未提供可用的验证方式',
  acme_http01_node_aggregate_required: '当前版本不支持文件验证（HTTP-01），请改用 DNS 验证',
  acme_http01_node_unsupported: '部分节点版本过低，不支持文件验证（HTTP-01），请升级节点或改用 DNS 验证',
  acme_http01_no_serving_node: '域名不是可用站点或站点线路组没有可用节点，无法进行文件验证（HTTP-01）',
  acme_challenge_publish_failed: '写入验证记录失败（DNS TXT 或节点验证文件）',
  acme_challenge_propagation_failed: '验证 TXT 记录尚未在权威 DNS 全部生效',
  acme_authorization_invalid: '证书签发机构验证域名失败',
  acme_challenge_cleanup_failed: '清理验证记录失败',
  acme_finalize_failed: '证书签发收尾失败',
  acme_certificate_invalid: '签发的证书校验未通过',
  acme_certificate_store_failed: '保存签发的证书失败',
  acme_operation_busy: '同一订单正在处理中',
  acme_operation_conflict: '证书订单状态冲突',
  acme_lease_lost: '处理中断，将自动重试',
  acme_operation_store_failed: '证书订单状态保存失败',
  acme_renewal_claim_failed: '续期任务领取失败',
  acme_cancelled: '证书申请已取消',
  acme_timeout: '证书签发处理超时，将自动重试',
  acme_eab_required: '该签发机构要求 EAB 凭据：请管理员在系统设置 > 网站默认 > 证书中填写，或改用 Let\'s Encrypt',
  acme_runtime_failed: '证书签发服务内部错误',
  acme_issue_result_invalid: '签发结果校验未通过',
  acme_challenge_type_invalid: '验证方式无效',
  acme_dns_provider_invalid: 'DNS API 配置无效',
  acme_dns_provider_unavailable: 'DNS API 暂不可用，请检查 DNS API 配置',
  acme_dns_zone_unavailable: '所选 DNS API 下没有该域名的解析域，无法用 DNS 验证',
  acme_http_provider_conflict: '文件验证配置冲突',
  acme_operation_snapshot_invalid: '证书订单快照无效',
  acme_order_state_invalid: '证书订单状态无效',
  acme_order_unavailable: '证书订单不存在或不可用',
  acme_outbox_payload_conflict: '证书申请任务内容冲突',
  acme_outbox_payload_invalid: '证书申请任务内容无效',
  acme_order_superseded: '已被新的申请取代',
  dns_propagation_timeout: 'DNS 解析等待超时',
  dns_provider_unavailable: 'DNS 服务商暂时不可用',
  dns_credentials_rejected: 'DNS 服务商凭据被拒绝',
  acme_validation_failed: 'ACME 域名验证失败',
  certificate_issuance_failed: '证书签发失败',
  acme_order_failed: '证书签发机构未完成订单',
  certificate_order_failed: '证书订单处理失败',
  deliveryUnconfirmed: '部分节点尚未确认 HTTP-01 验证文件，请检查节点在线状态和配置发布结果',
  txt_credentials: 'DNS 服务商拒绝了请求，请核对账号凭据和解析区写入权限',
  txt_zone: '无法确认解析区，请核对托管账号和授权范围',
  txt_limited: 'DNS 服务商限制了请求频率，请稍后再试',
  txt_quota: 'DNS 记录数已达上限，请检查服务商配额',
  txt_timeout: 'DNS 请求超时，TXT 写入结果待核对，请勿重复添加',
  txt_unavailable: 'DNS 服务暂不可用，请核对 TXT 记录是否已写入',
  txt_cleanup_credentials: 'DNS 服务商拒绝了清理请求，请核对账号凭据和解析区删除权限',
  txt_cleanup_zone: '无法确认解析区，请核对托管账号和授权范围',
  txt_cleanup_limited: 'DNS 服务商限制了请求频率，请稍后再试',
  txt_cleanup_quota: 'DNS 服务商拒绝了清理请求，请检查服务商配额',
  txt_cleanup_timeout: 'DNS 请求超时，TXT 清理结果待核对，请核对 TXT 记录是否已删除',
  txt_cleanup_unavailable: 'DNS 服务暂不可用，请核对 TXT 记录是否已删除',
  txtRecord: '解析区 {{zone}} · TXT 记录 {{record}}',
  unknown: '证书申请失败',
  retrying: '重试中：{{reason}}',
  expandReason: '展开原因',
  collapseReason: '收起原因',
} as const

type Messages = Record<keyof typeof zhCN, string>

const enUS: Messages = {
  acme_invalid_input: 'The certificate request is invalid',
  acme_key_unavailable: 'The certificate key is unavailable',
  acme_account_unavailable: 'The CA account is unavailable',
  acme_directory_unavailable: 'The certificate authority cannot be reached',
  acme_rate_limited: 'Certificate issuance was rate limited; it retries automatically',
  acme_order_rejected: 'The certificate authority rejected the order',
  acme_order_outcome_uncertain: 'The order outcome is uncertain and is being checked',
  acme_challenge_unavailable: 'The certificate authority offered no usable challenge',
  acme_http01_node_aggregate_required: 'File validation (HTTP-01) is not available in this version; use DNS validation',
  acme_http01_node_unsupported: 'Some nodes run an agent without file validation (HTTP-01); upgrade them or use DNS validation',
  acme_http01_no_serving_node: 'The domain is not an active site or its line group has no serving node, so file validation (HTTP-01) is not possible',
  acme_challenge_publish_failed: 'Writing the validation record failed (DNS TXT or the node validation file)',
  acme_challenge_propagation_failed: 'The validation TXT record is not live on every authoritative DNS server yet',
  acme_authorization_invalid: 'The certificate authority could not validate the domain',
  acme_challenge_cleanup_failed: 'Cleaning up the validation record failed',
  acme_finalize_failed: 'Finalizing the certificate failed',
  acme_certificate_invalid: 'The issued certificate failed validation',
  acme_certificate_store_failed: 'Saving the issued certificate failed',
  acme_operation_busy: 'The order is already being processed',
  acme_operation_conflict: 'The certificate order state conflicts',
  acme_lease_lost: 'Processing was interrupted and retries automatically',
  acme_operation_store_failed: 'Saving the certificate order state failed',
  acme_renewal_claim_failed: 'Claiming the renewal failed',
  acme_cancelled: 'The certificate request was cancelled',
  acme_timeout: 'Issuance timed out and retries automatically',
  acme_eab_required: 'This certificate authority requires EAB credentials: an administrator sets them under System settings > Website defaults > Certificate, or switch to Let\'s Encrypt',
  acme_runtime_failed: 'The issuance service failed internally',
  acme_issue_result_invalid: 'The issuance result failed validation',
  acme_challenge_type_invalid: 'The challenge type is invalid',
  acme_dns_provider_invalid: 'The DNS API configuration is invalid',
  acme_dns_provider_unavailable: 'The DNS API is unavailable; check the DNS API configuration',
  acme_dns_zone_unavailable: 'The selected DNS API hosts no zone for this domain, so DNS validation cannot work',
  acme_http_provider_conflict: 'The file validation configuration conflicts',
  acme_operation_snapshot_invalid: 'The certificate order snapshot is invalid',
  acme_order_state_invalid: 'The certificate order state is invalid',
  acme_order_unavailable: 'The certificate order is missing or unavailable',
  acme_outbox_payload_conflict: 'The issuance task content conflicts',
  acme_outbox_payload_invalid: 'The issuance task content is invalid',
  acme_order_superseded: 'Replaced by a newer request',
  dns_propagation_timeout: 'DNS propagation timed out',
  dns_provider_unavailable: 'The DNS provider is unavailable',
  dns_credentials_rejected: 'The DNS provider rejected the credentials',
  acme_validation_failed: 'ACME domain validation failed',
  certificate_issuance_failed: 'Certificate issuance failed',
  acme_order_failed: 'The certificate authority did not complete the order',
  certificate_order_failed: 'The certificate order failed',
  deliveryUnconfirmed: 'Some nodes have not confirmed the HTTP-01 file. Check node health and configuration delivery.',
  txt_credentials: 'The DNS provider rejected the request. Check the credentials and zone write permissions.',
  txt_zone: 'The zone could not be verified. Check the hosting account and its access to this zone.',
  txt_limited: 'The DNS provider rate limited the request. Try again later.',
  txt_quota: 'The DNS record limit was reached. Check the provider quota.',
  txt_timeout: 'The DNS request timed out. Check the TXT record before adding it again.',
  txt_unavailable: 'DNS service is unavailable. Check whether the TXT record was created.',
  txt_cleanup_credentials: 'The DNS provider rejected the cleanup request. Check the credentials and zone delete permissions.',
  txt_cleanup_zone: 'The zone could not be verified. Check the hosting account and its access to this zone.',
  txt_cleanup_limited: 'The DNS provider rate limited the request. Try again later.',
  txt_cleanup_quota: 'The DNS provider rejected the cleanup request. Check the provider quota.',
  txt_cleanup_timeout: 'The DNS request timed out. Check whether the TXT record was deleted.',
  txt_cleanup_unavailable: 'DNS service is unavailable. Check whether the TXT record was deleted.',
  txtRecord: 'Zone {{zone}} · TXT record {{record}}',
  unknown: 'Certificate request failed',
  retrying: 'Retrying: {{reason}}',
  expandReason: 'Show full reason',
  collapseReason: 'Hide full reason',
}

function pseudoText(value: string): string {
  return `［${value.split(/({{[^}]+}})/g).map((part) => (
    part.startsWith('{{') ? part : [...part].map((char) => /\s/u.test(char) ? char : `${char}~`).join('')
  )).join('')}］`
}

const pseudo = Object.fromEntries(Object.entries(zhCN).map(([key, value]) => [key, pseudoText(value)])) as Messages

for (const [locale, messages] of Object.entries({ 'zh-CN': zhCN, 'en-US': enUS, 'qps-ploc': pseudo, 'qps-Ploc': pseudo })) {
  i18n.addResourceBundle(locale, 'certificateFailureCodes', messages, true, true)
}

const messageKeys = new Set(['unknown', 'retrying', 'expandReason', 'collapseReason', 'deliveryUnconfirmed', 'txtRecord'])
const knownCodes = new Set(Object.keys(zhCN).filter((code) => !messageKeys.has(code) && !code.startsWith('txt_')))

// certificateFailureMessage renders a known code; unknown codes (never the raw
// code, which may carry CA text) fall back to the generic message.
export function certificateFailureMessage(code: string, t: TFunction<'certificateFailureCodes'>): string {
  return knownCodes.has(code) ? t(code as keyof typeof zhCN) : t('unknown')
}

// Keep the category and detail on the same attempt, even after a retry succeeds.
export function certificateOrderFailureText(
  order: { status: string, challenge_type: string, domains: readonly string[], failure_code?: string, failure_reason?: string,
    retry_error_code?: string, retry_error_reason?: string },
  t: TFunction<'certificateFailureCodes'>,
): { category?: string, reason?: string } {
  const retry = !order.failure_code && ['pending', 'validating', 'issuing'].includes(order.status)
  const code = retry ? order.retry_error_code : order.failure_code
  if (!code) return {}
  let category = certificateFailureMessage(code, t)
  let reason = (retry ? order.retry_error_reason : order.failure_reason) || undefined
  // Cleanup failures carry the same classified dns01 detail as publish
  // failures (stock orders may have only the cleanup error left, #9): parse
  // it the same way, with the same zone/record ownership checks, and never
  // show the structured detail itself.
  if (code === 'acme_challenge_publish_failed' || code === 'acme_challenge_cleanup_failed'
    || (code === 'acme_timeout' && reason?.startsWith('dns01|'))) {
    const detail = reason
    reason = undefined
    if (code === 'acme_challenge_publish_failed' && order.challenge_type === 'http-01' && detail === 'http01|unconfirmed') {
      category = t('deliveryUnconfirmed')
    } else if (order.challenge_type === 'dns-01' && detail) {
      const match = /^dns01\|(credentials|zone|limited|quota|timeout|unavailable)\|([a-z0-9.-]+)\|_acme-challenge\.([a-z0-9.-]+)$/.exec(detail)
      if (match && (code !== 'acme_timeout' || match[1] === 'timeout')) {
        const [, kind, zone, name] = match
        if ((name === zone || name.endsWith(`.${zone}`)) && order.domains.some((domain) => domain === name || domain === `*.${name}`)) {
          const record = t('txtRecord', { zone, record: `_acme-challenge.${name}` })
          if (code === 'acme_challenge_cleanup_failed') {
            reason = `${t(`txt_cleanup_${kind}` as keyof Messages)}（${record}）`
          } else {
            category = t(`txt_${kind}` as keyof Messages)
            reason = record
          }
        }
      }
    }
  }
  return { category: retry ? t('retrying', { reason: category }) : category, reason }
}
