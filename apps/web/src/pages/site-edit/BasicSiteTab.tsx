import { useEffect, useState } from 'react'
import { App, Button, Input, InputNumber, Modal, Popconfirm, Radio, Select, Switch, Tag, Tooltip, Typography } from 'antd'
import { CircleHelp, Clipboard, Globe2, Pencil, Plus, ShieldCheck, Trash2 } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useQueryClient } from '@tanstack/react-query'
import '../../i18n/siteTransfer'
import '../../i18n/siteAutoCertificate'
import { useSearchParams } from 'react-router-dom'
import { MODAL_WIDTH, ModalFooter } from '@cdnca/ui'

import {
  backupOriginLines,
  canonicalSiteDomains,
  expandBackupOrigins,
  inheritedOriginPort,
  parseOriginLine,
  type OriginBalanceMethod,
  type OriginFailbackMode,
  type SiteBasicConfig,
  type SiteDetail,
  type SiteOrigin,
  type SiteOriginPool,
  type SiteStatus,
  withInheritedOriginPorts,
} from '../../api/sites'
import type { AppRole } from '../../auth/session'
import { formatDateTime } from '../../i18n/formatters'
import '../../i18n/cnameAllocations'
import '../../i18n/siteListenerDomains'
import '../../i18n/siteHttps'
import type { BasicValidationErrors } from './siteEditValidation'
import BalanceKeyFields from './BalanceKeyFields'
import BalanceMethodChoices from './BalanceMethodChoices'
import { FormRow, HelpTip } from './SiteEditFields'
import { SiteOriginStatusCard } from './SiteOriginStatusCard'
import CnameFailureReason from './CnameFailureReason'
import CnameFailureActions from './CnameFailureActions'
import CnamePending from './CnamePending'
import SiteCnameChangeModal from './SiteCnameChangeModal'
import { cnameFailureText } from './cnameFailureText'
import { useSessionStore } from '../../auth/session'
import { SiteGroupSelect } from './SitePackageGroupSelects'
import '../../i18n/siteOriginForwarding'
import '../../i18n/originWeight'
import { weightShares } from '../originWeightShare'
import { SitePackageQuotaError, type SitePackageQuotaField, type SitePackageQuotaNotice } from './SitePackageQuotaError'
import './BasicSiteTab.css'

// basic.status 是站点开关（enabled 为假时只能是 disabled），不是访问状态，不译成“正常”；
// 访问状态看页头（siteHeadlineTag）。syncing/sync_failed 是早期存量值，站点同样是启用的（同步状态在页头单独显示）。
const statusLabels: Record<SiteStatus, { color: string; key: string }> = {
  active: { color: 'success', key: 'states.siteSwitch.enabled' },
  disabled: { color: 'default', key: 'states.siteSwitch.disabled' },
  package_expired: { color: 'warning', key: 'states.package_expired' },
  traffic_exceeded: { color: 'warning', key: 'states.traffic_exceeded' },
  locked: { color: 'error', key: 'states.locked' },
  syncing: { color: 'success', key: 'states.siteSwitch.enabled' },
  sync_failed: { color: 'success', key: 'states.siteSwitch.enabled' },
}

// A new origin uses the pool's 回源端口 (the competitor's 源地址 without a port).
const emptyOrigin: SiteOrigin = { host: '', port: 80, weight: 1, enabled: true, level: 0, max_conns: 0, port_inherited: true }

function dateText(value: string, language: string, placeholder: string): string {
  return formatDateTime(value, language) || value || placeholder
}

// textBackups is the box's text as the backup list it saves to.
function textBackups(text: string): string {
  return backupOriginLines(expandBackupOrigins({ origins: [], backup_origins: text.split('\n') }).origins).join('\n')
}

// backupLinesError: the first malformed line, or more than 15 backups.
function backupLinesError(text: string): { key: 'backupInvalid' | 'backupTooMany'; line?: number } | null {
  const lines = text.split('\n')
  for (const [index, line] of lines.entries()) {
    if (line.trim() && !parseOriginLine(line)) return { key: 'backupInvalid', line: index + 1 }
  }
  return textBackups(text).split('\n').filter(Boolean).length > 15 ? { key: 'backupTooMany' } : null
}

function splitValues(value: string): string[] {
  return value.split(/[\s,]+/u).map((item) => item.trim()).filter(Boolean)
}

export interface BasicSiteTabProps {
  detail: SiteDetail
  role: AppRole
  value: SiteBasicConfig
  originPool: SiteOriginPool
  errors: BasicValidationErrors
  // A save refused by the package quota: marked under its field with the way to more quota.
  packageQuota?: SitePackageQuotaNotice
  originError?: string
  readOnly?: boolean
  canManageDNS?: boolean
  autoCertificate?: {
    checked: boolean
    onChange: (checked: boolean) => void
    status?: SiteDetail['auto_certificate']
    retry?: () => void
  }
  originReadOnly?: boolean
  onChange: (value: SiteBasicConfig) => void
  onOriginChange: (value: SiteOriginPool) => void
  onBlockedAction: (action: string) => void
  // The origin status card (probe state, switch back); absent in tests
  // that do not cover it.
  accessToken?: string
  canManageOrigins?: boolean
  // The site's tenant scope (platform: the site's, tenant: its own) for the
  // group select; absent: it shows only the current value.
  selectScopeID?: string
  // 更换所属用户 (platform administrator): opens the transfer dialog.
  onTransfer?: () => void
  // 生成中的轮询到上限仍未出结果时给“刷新状态”（缺省不显示）。
  cnamePollExpired?: boolean
  onCnameRecheck?: () => void
  cnameReadOnly?: boolean
  onCnameChanged?: (saved: SiteDetail) => void
}

export default function BasicSiteTab({
  detail,
  role,
  value,
  originPool,
  errors,
  packageQuota,
  originError,
  readOnly = false,
  canManageDNS = false,
  autoCertificate,
  originReadOnly = false,
  onChange,
  onOriginChange,
  accessToken,
  canManageOrigins = false,
  selectScopeID,
  onTransfer,
  cnamePollExpired = false,
  onCnameRecheck,
  cnameReadOnly = false,
  onCnameChanged,
}: BasicSiteTabProps) {
  const { t, i18n } = useTranslation(['sites', 'cnameAllocations', 'siteOriginForwarding'])
  const { t: tW } = useTranslation('originWeight')
  const { t: tCname } = useTranslation('siteCnameRegeneration')
  const cnameSessionEpoch = useSessionStore((state) => state.sessionEpoch)
  const queryClient = useQueryClient()
  const { modal } = App.useApp()
  const { t: tHttps } = useTranslation('siteHttps')
  const { t: tTransfer } = useTranslation('siteTransfer')
  const cnameReason = cnameFailureText(value.cname_failure_code, value.cname_domain, tCname, i18n.exists, role === 'admin')
  const cnameTransition = value.cname_state === 'pending' || value.cname_state === 'failed'
  const cnameTarget = cnameTransition && value.cname_domain
    ? tCname(value.cname_state === 'pending' ? 'transition.pendingDomain' : 'transition.failedDomain', { domain: value.cname_domain }) : null
  // 失败码有具体原因时弹窗只写这一句；诊断明细（含管理员菜单路径）只在管理员遇到未知码时附上。
  const cnameReasonKnown = Boolean(value.cname_failure_code) && i18n.exists(`siteCnameRegeneration:failures.${value.cname_failure_code}`)
  const [, setSearchParams] = useSearchParams()
  const { t: tCert } = useTranslation('siteAutoCertificate')
  const certificate = autoCertificate?.status
  const reason = certificate?.failure_code
  const httpsLocked = detail.https_certificate_bound === false && !value.https_enabled && !(value.enabled && autoCertificate?.checked)
  const language = i18n.resolvedLanguage ?? i18n.language
  const [newDomain, setNewDomain] = useState('')
  const fieldError = (field: SitePackageQuotaField) => {
    const text = errors[field]
    if (!text) return null
    return packageQuota?.field === field && packageQuota.text === text
      ? <SitePackageQuotaError notice={packageQuota} admin={role === 'admin'} />
      : <span className="site-field-error">{text}</span>
  }
  const [domainsOpen, setDomainsOpen] = useState(false)
  const [domainsDraft, setDomainsDraft] = useState('')
  const [cnameOpen, setCnameOpen] = useState(false)
  const onCnameLabelSaved = (saved: SiteDetail) => {
    onCnameChanged?.(saved)
    setCnameOpen(false)
    void queryClient.invalidateQueries({ predicate: (query) => JSON.stringify(query.queryKey).includes(detail.id) })
  }
  const [originOpen, setOriginOpen] = useState(false)
  const [originDraft, setOriginDraft] = useState<SiteOrigin>(emptyOrigin)
  const [editingOrigin, setEditingOrigin] = useState<number | null>(null)
  // The backup box keeps what the user typed (blank lines, order); the pool
  // carries the levels it expands to.
  const savedBackups = backupOriginLines(originPool.origins).join('\n')
  const [backupText, setBackupText] = useState(savedBackups)
  useEffect(() => {
    // a reset or a saved pool replaces the box unless it already says the same
    setBackupText((current) => textBackups(current) === savedBackups ? current : savedBackups)
  }, [savedBackups])
  const primaries = originPool.origins.map((origin, index) => ({ origin, index })).filter(({ origin }) => (origin.level ?? 0) === 0)
  const backupError = backupLinesError(backupText)
  const changeBackups = (text: string) => {
    setBackupText(text)
    const primaryOrigins = originPool.origins.filter((origin) => (origin.level ?? 0) === 0)
    onOriginChange(expandBackupOrigins({ ...originPool, origins: primaryOrigins, backup_origins: text.split('\n') }))
  }
  const status = statusLabels[value.status]
  // Each origin's share within its level (backups are their own levels)
  const shares = weightShares(originPool.origins)
  const leastConn = originPool.balance_method === 'least_conn'
  const shareText = (share: number | null) => share === null ? tW('disabled') : tW(leastConn ? 'shareLeastConn' : 'share', { share })
  const draftShare = (() => {
    if (!originDraft.enabled) return tW('draftDisabled')
    const origins = originPool.origins.map((origin) => ({ ...origin }))
    const draft = { ...originDraft, level: originDraft.level ?? 0 }
    if (editingOrigin === null) origins.push(draft)
    else origins[editingOrigin] = draft
    const share = weightShares(origins)[editingOrigin ?? origins.length - 1] ?? 0
    return tW(leastConn ? 'draftShareLeastConn' : 'draftShare', { share })
  })()
  const enabledOrigins = originPool.origins.filter((origin) => origin.enabled).length
  const healthCheckEnabled = originPool.failover_tries > 1
  const changeBalance = (balanceMethod: OriginBalanceMethod) => {
    // The key fields exist only for their method; the server rejects them otherwise.
    const { hash_key: hashKey, sticky, ...rest } = originPool
    onOriginChange({
      ...rest, balance_method: balanceMethod,
      ...(balanceMethod === 'hash' ? { hash_key: hashKey || '$remote_addr' } : {}),
      ...(balanceMethod === 'sticky' ? { sticky: sticky ?? { source: 'cookie', name: 'cdnca_route' } } : {}),
    })
  }

  // TECH-04: a block's head (changes save themselves, no save button).
  const blockHead = (block: 'basic' | 'origin', id: string) => (
    <div className="site-basic-block-head">
      <h2 id={id}>{t(block === 'basic' ? 'edit.saveScope.blocks.basic' : 'edit.saveScope.blocks.origin')}</h2>
    </div>
  )

  const goToTab = (tab: 'origin' | 'https', conditional = false) => {
    setSearchParams((current) => {
      const next = new URLSearchParams(current)
      next.set('tab', tab)
      if (conditional) next.set('conditional', '1')
      return next
    })
  }

  const updateDomains = (raw: string) => {
    const draft = splitValues(raw)
    onChange({ ...value, domains: canonicalSiteDomains(draft) ?? draft })
  }

  const addDomain = () => {
    const draft = splitValues(newDomain)
    if (draft.length === 0) return
    const domains = [...value.domains, ...draft]
    onChange({ ...value, domains: canonicalSiteDomains(domains) ?? domains })
    setNewDomain('')
  }

  const closeOrigin = () => { setOriginOpen(false); setEditingOrigin(null) }

  const saveOrigin = () => {
    const nextOrigin = { ...originDraft, host: originDraft.host.trim() }
    if (!nextOrigin.host) return
    const origins = originPool.origins.map((origin) => ({ ...origin }))
    if (editingOrigin === null) origins.push(nextOrigin)
    else origins[editingOrigin] = nextOrigin
    onOriginChange(withInheritedOriginPorts({ ...originPool, origins }))
    setOriginDraft(emptyOrigin)
    setEditingOrigin(null)
    setOriginOpen(false)
  }

  return (
    <div className="site-edit-tab-panel site-basic-panel">
      <section className="site-basic-block" aria-labelledby="site-basic-block-basic">
      {blockHead('basic', 'site-basic-block-basic')}
      <section className="site-basic-section" id="site-basic-settings">
        <h3>{t('edit.basic.sections.settings')}</h3>
        <div className="site-basic-facts">
          {onTransfer ? (
            <div className="site-basic-fact">
              <span>{tTransfer('owner')}</span>
              <strong>{detail.owner?.display_name || t('values.placeholder')}</strong>
              <Button type="link" size="small" disabled={readOnly} onClick={onTransfer}>{tTransfer('action')}</Button>
            </div>
          ) : null}
          <div className="site-basic-fact">
            <span>{t('edit.basic.fields.status')}</span>
            <Tag color={status.color} data-testid="site-basic-status">{t(status.key)}</Tag>
          </div>
          <div className="site-basic-fact">
            <span>{t('edit.basic.fields.createdAt')}</span>
            <strong>{dateText(detail.created_at, language, t('values.placeholder'))}</strong>
          </div>
          <div className="site-basic-fact">
            <span>{t('edit.basic.fields.updatedAt')}</span>
            <strong>{dateText(detail.updated_at, language, t('values.placeholder'))}</strong>
          </div>
          <div className="site-basic-fact">
            <span>{t('edit.basic.fields.group')}<Tooltip title={t('edit.basic.help.group')}><span className="site-basic-fact-tip site-form-row-tip" role="img" tabIndex={0} aria-label={t('edit.basic.help.group')}><CircleHelp size={14} aria-hidden="true" /></span></Tooltip></span>
            {selectScopeID ? (
              <SiteGroupSelect accessToken={accessToken} platform={role === 'admin'} scopeID={selectScopeID} ownerID={detail.owner?.id ?? ''}
                ownerName={detail.owner?.display_name} value={value} readOnly={readOnly} onChange={onChange} />
            ) : (
              <Select aria-label={t('edit.basic.fields.group')} value={value.group_id} allowClear disabled={readOnly} placeholder={t('edit.basic.selectPlaceholder')} options={value.group_id ? [{ value: value.group_id, label: value.group_name || value.group_id }] : []} onChange={(groupId) => onChange({ ...value, group_id: groupId ?? null })} />
            )}
          </div>
          <div className="site-basic-fact">
            <span>{value.cname && cnameTransition ? tCname('transition.current') : t('edit.basic.fields.cname')}</span>
            <div className="site-basic-cname" style={cnameTarget ? { flexWrap: 'wrap' } : undefined}>
              {value.cname || (value.cname_state !== 'failed' && value.cname_state !== 'pending') ? <strong>{value.cname || t('values.placeholder')}</strong> : null}
              {value.cname_state === 'pending' ? <CnamePending code={value.cname_pending_code} taskID={value.cname_task_id} admin={role === 'admin'} /> : null}
              {value.cname_state === 'failed' ? <CnameFailureActions code={value.cname_failure_code} reason={cnameReason} admin={role === 'admin'} siteID={detail.id} taskID={value.cname_task_id} onRegenerate={canManageDNS ? () => onChange({ ...value, cname_regenerate: true }) : undefined} regenerateDisabled={readOnly} extraDetail={accessToken && role === 'admin' && detail.scope_id && !cnameReasonKnown ? <CnameFailureReason accessToken={accessToken} siteID={detail.id} audience={{ kind: 'platform', scopeID: detail.scope_id }} /> : null} /> : null}
              {value.cname_state === 'pending' && cnamePollExpired ? (
                <span className="site-cname-poll-timeout" role="status" data-testid="site-basic-cname-poll-timeout">
                  {tCname('pending.pollTimeout')}
                  {onCnameRecheck ? <Button type="link" size="small" onClick={onCnameRecheck}>{tCname('pending.recheck')}</Button> : null}
                </span>
              ) : null}
              {value.cname ? (
                <Tooltip title={t('edit.basic.actions.copyCname')}>
                  <Button type="text" size="small" aria-label={t('edit.basic.actions.copyCname')} icon={<Clipboard size={14} aria-hidden="true" />} onClick={() => { if (navigator.clipboard) void navigator.clipboard.writeText(value.cname) }} />
                </Tooltip>
              ) : null}
              {canManageDNS && value.cname_state === 'pending' && !value.cname_regenerate ? (
                <Button type="link" size="small" data-testid="site-basic-cname-regenerate" disabled={readOnly}
                  onClick={() => modal.confirm({
                    // 换 CNAME 前提醒旧地址约 24 小时后失效（失败弹窗里的“重新生成”本身就是确认，不再弹）。
                    title: tCname('rotateTitle', { domain: value.domains[0] ?? value.cname }), content: tCname('rotateWarning'),
                    okText: tCname('confirm'), cancelText: t('actions.cancel'), onOk: () => onChange({ ...value, cname_regenerate: true }),
                  })}>
                  {tCname('action')}
                </Button>
              ) : null}
              <Button type="link" size="small" disabled={readOnly || cnameReadOnly || !canManageDNS} onClick={() => setCnameOpen(true)}>
                {t('edit.actions.changeCname')}
              </Button>
              {cnameTarget ? <Typography.Text type="secondary" style={{ flexBasis: '100%', overflowWrap: 'anywhere' }}>{cnameTarget}</Typography.Text> : null}
            </div>
          </div>
        </div>
      </section>

      <section className="site-basic-section" id="site-basic-domains">
        <div className="site-basic-section-heading">
          <div>
            <div className="site-basic-title-line"><h3>{t('edit.basic.sections.domains')}</h3><span>{t('edit.basic.counts.domains', { count: value.domains.length })}</span></div>
            <p>{t('edit.basic.help.domains')}</p>
          </div>
          <Button disabled={readOnly} onClick={() => { setDomainsDraft(value.domains.join('\n')); setDomainsOpen(true) }}>
            {t('edit.basic.actions.batchDomains')}
          </Button>
        </div>
        <Input
          className="site-basic-domain-source"
          aria-label={t('edit.basic.fields.domain')}
          status={errors.domains ? 'error' : undefined}
          disabled={readOnly}
          value={value.domains.join(' ')}
          onChange={(event) => {
            const draft = splitValues(event.target.value)
            const inputType = (event.nativeEvent as InputEvent).inputType
            const partial = inputType === 'insertText' && draft.some((domain) => domain === '*' || domain.endsWith('.'))
            onChange({ ...value, domains: partial ? draft : canonicalSiteDomains(draft) ?? draft })
          }}
        />
        <div className="site-basic-domain-editor">
          <div className="site-basic-domain-tags">
            {value.domains.map((domain) => (
              <Tag key={domain} closable={!readOnly} onClose={(event) => { event.preventDefault(); onChange({ ...value, domains: value.domains.filter((item) => item !== domain) }) }}>
                <Globe2 size={13} aria-hidden="true" />
                {domain}
              </Tag>
            ))}
          </div>
          <div className="site-basic-domain-add">
            <Input aria-label={t('edit.basic.aria.newDomain')} disabled={readOnly} value={newDomain} placeholder={t('edit.basic.placeholders.domain')} onChange={(event) => setNewDomain(event.target.value)} onPressEnter={addDomain} />
            <Button type="primary" aria-label={t('edit.basic.aria.addDomain')} disabled={readOnly || !newDomain.trim()} icon={<Plus size={15} aria-hidden="true" />} onClick={addDomain} />
          </div>
        </div>
        {fieldError('domains')}
        {autoCertificate && value.enabled && (
          <div className="site-basic-ipv6-row">
            <div>
              <strong>{tCert('enable')}</strong>
              <p role="status" aria-live="polite">
                {!value.https_enabled ? tCert('requiresHTTPS') : certificate?.state === 'failed' ? (
                  <>
                    {tCert(reason && i18n.exists(`siteAutoCertificate:failure.${reason}`) ? `failure.${reason}` : 'failure.request_failed')}
                    <Button size="small" type="link" disabled={readOnly || !autoCertificate.retry} onClick={autoCertificate.retry}>{tCert('retry')}</Button>
                  </>
                ) : certificate ? tCert(`state.${certificate.state}`) : tCert('whenAdded')}
              </p>
            </div>
            <Switch aria-label={tCert('enable')} checked={autoCertificate.checked} disabled={readOnly} onChange={autoCertificate.onChange} />
          </div>
        )}
        <div className="site-basic-ipv6-row">
          <div><strong>{t('edit.basic.fields.cacheShared')}</strong><p>{t('edit.basic.help.cacheShared')}</p></div>
          <Switch aria-label={t('edit.basic.aria.cacheShared')} checked={value.cache_shared_across_domains ?? false} disabled={readOnly} onChange={(checked) => onChange({ ...value, cache_shared_across_domains: checked })} />
        </div>
      </section>

      <section className="site-basic-section" id="site-basic-access">
        <h3>{t('edit.basic.sections.access')}</h3>
        <div className="site-basic-access-grid">
          <article className="site-basic-access-card">
            <div className="site-basic-access-icon"><Globe2 size={19} aria-hidden="true" /></div>
            <div className="site-basic-access-content">
              <div className="site-basic-access-title">
                <strong>HTTP</strong>
                {/* PJ-C03: HTTP listening is required (the service rejects http_enabled=false and every
                    site keeps at least one HTTP port), so the switch is shown on and fixed, with the reason. */}
                <Tooltip title={t('edit.basic.help.httpRequired')}><Switch aria-label={t('edit.basic.aria.httpEnabled')} checked disabled /></Tooltip>
              </div>
              <p>{t('edit.basic.status.http', { state: t('edit.basic.values.open'), ports: value.http_listen_ports.join(', ') || t('values.placeholder') })}</p>
              <div className="site-basic-access-ports">
                <span>{t('edit.basic.fields.listenPorts')}</span>
                <Input aria-label={t('edit.basic.aria.httpPorts')} status={errors.http_listen_ports ? 'error' : undefined} disabled={readOnly} value={value.http_listen_ports.join(' ')} placeholder={t('edit.basic.placeholders.ports')} onChange={(event) => onChange({ ...value, http_listen_ports: splitValues(event.target.value) })} />
              </div>
              {fieldError('http_listen_ports')}
              <div className="site-basic-access-ports">
                <span>IPv6</span>
                <div className="site-basic-access-ipv6">
                  <Switch aria-label={t('edit.basic.aria.ipv6Enabled')} checked={value.ipv6_enabled} disabled={readOnly} onChange={(checked) => onChange({ ...value, ipv6_enabled: checked })} />
                  <Tag color={detail.listener_state.ipv6_runtime_state === 'active' ? 'success' : detail.listener_state.ipv6_runtime_state === 'failed' ? 'error' : 'default'}>{t(`edit.basic.runtime.${detail.listener_state.ipv6_runtime_state}`)}</Tag>
                  <Tooltip title={t('edit.basic.help.ipv6')}><span className="site-form-row-tip" role="img" tabIndex={0} aria-label={t('edit.basic.help.ipv6')}><CircleHelp size={14} aria-hidden="true" /></span></Tooltip>
                </div>
              </div>
            </div>
          </article>
          <article className="site-basic-access-card">
            <div className="site-basic-access-icon is-secure"><ShieldCheck size={19} aria-hidden="true" /></div>
            <div className="site-basic-access-content">
              <div className="site-basic-access-title">
                <strong>HTTPS</strong>
                <Tooltip title={httpsLocked ? t('edit.basic.help.httpsCertificateRequired') : undefined}>
                  <Switch aria-label={t('edit.basic.aria.httpsEnabled')} checked={value.https_enabled} disabled={readOnly || httpsLocked} onChange={(checked) => onChange({ ...value, https_enabled: checked })} />
                </Tooltip>
              </div>
              <p>{t('edit.basic.status.https', { state: value.https_enabled ? t('edit.basic.values.open') : t('edit.basic.values.closed'), ports: value.https_listen_ports.join(', ') || t('values.placeholder') })}</p>
              {value.https_enabled ? (
                <div className="site-basic-access-ports">
                  <span>{t('edit.basic.fields.listenPorts')}</span>
                  <Input aria-label={t('edit.basic.aria.httpsPorts')} status={errors.https_listen_ports ? 'error' : undefined} disabled={readOnly} value={value.https_listen_ports.join(' ')} placeholder={tHttps('ports.placeholder')} onChange={(event) => onChange({ ...value, https_listen_ports: splitValues(event.target.value) })} />
                </div>
              ) : (
                <p className="site-basic-access-hint">{t(httpsLocked ? 'edit.basic.help.httpsCertificateRequired' : 'edit.basic.help.httpsClosed')}</p>
              )}
              <div className="site-basic-access-actions">
                <Button size="small" onClick={() => goToTab('https')}>{t('edit.basic.actions.httpsSettings')}</Button>
              </div>
              {fieldError('https_listen_ports')}
            </div>
          </article>
        </div>
      </section>
      </section>

      <section className="site-basic-block" aria-labelledby="site-basic-block-origin">
      {blockHead('origin', 'site-basic-block-origin')}
      <section className="site-basic-section" id="site-basic-origins">
        {/* 源站列表与备用源两列并排（原来上下各占一整行）。 */}
        <div className="site-basic-origin-pair">
        <div className="site-basic-origin-primary">
        <div className="site-basic-section-heading">
          <div><div className="site-basic-title-line"><h3>{t('edit.basic.sections.originList')}</h3><span>{t('edit.basic.counts.origins', { count: originPool.origins.length })}</span>
            {/* 权重与当前负载方式的说明只在帮助里，不再常驻一段。 */}
            <HelpTip tip={`${tW('help')} ${tW(`method.${originPool.balance_method}`)}`} />
          </div><p>{t('edit.basic.help.originList')}</p></div>
          <Button type="primary" aria-label={t('edit.actions.addOrigin')} disabled={originReadOnly} icon={<Plus size={15} aria-hidden="true" />} onClick={() => { setOriginDraft(emptyOrigin); setEditingOrigin(null); setOriginOpen(true) }}>
            {t('edit.basic.actions.addOriginShort')}
          </Button>
        </div>
        <div className={originError ? 'site-basic-origin-list has-error' : 'site-basic-origin-list'}>
          {primaries.map(({ origin, index }) => (
            <div className="site-basic-origin-row" key={`${origin.host}:${origin.port}:${index}`}>
              <div className="site-basic-origin-index">#{index + 1}</div>
              <div className="site-basic-origin-address"><strong>{origin.host.includes(':') ? `[${origin.host}]:${origin.port}` : `${origin.host}:${origin.port}`}</strong><span>{t('edit.basic.origin.meta', { weight: origin.weight })}{' · '}{shareText(shares[index])}</span></div>
              <Tag color={origin.enabled ? 'success' : 'default'}>{origin.enabled ? t('edit.basic.origin.enabled') : t('edit.basic.origin.disabled')}</Tag>
              <Tooltip title={t('actions.edit')}>
                <Button type="text" aria-label={t('actions.edit')} disabled={originReadOnly} icon={<Pencil size={15} aria-hidden="true" />} onClick={() => { setEditingOrigin(index); setOriginDraft({ ...origin }); setOriginOpen(true) }} />
              </Tooltip>
              <Popconfirm title={t('edit.confirm.deleteOrigin')} okText={t('actions.delete')} cancelText={t('actions.cancel')} disabled={originReadOnly} onConfirm={() => onOriginChange({ ...originPool, origins: originPool.origins.filter((_, itemIndex) => itemIndex !== index) })}>
                <Tooltip title={t('actions.delete')}><Button type="text" danger aria-label={t('actions.delete')} disabled={originReadOnly} icon={<Trash2 size={15} aria-hidden="true" />} /></Tooltip>
              </Popconfirm>
            </div>
          ))}
        </div>
        {originError ? <span className="site-field-error">{originError}</span> : null}
        </div>
        <div className="site-basic-backup-origins">
          <div className="site-basic-title-line">
            <h3><label htmlFor="site-backup-origins">{t('siteOriginForwarding:fields.backupOrigins')}</label></h3>
            <HelpTip tip={`${t('siteOriginForwarding:failover.backupHelp')} ${tW('backup')}`} />
          </div>
          {/* 说明在 (?) 里；输入框的可访问描述用这段视觉隐藏的文字（被引用节点的 aria-label 不一定计入描述）。 */}
          <span id="site-backup-origins-help" className="visually-hidden">{t('siteOriginForwarding:failover.backupHelp')} {tW('backup')}</span>
          <Input.TextArea id="site-backup-origins" aria-describedby="site-backup-origins-help" status={backupError ? 'error' : undefined}
            autoSize={{ minRows: 3, maxRows: 15 }} disabled={originReadOnly} value={backupText}
            placeholder={t('siteOriginForwarding:failover.backupPlaceholder')} onChange={(event) => changeBackups(event.target.value)} />
          {backupError ? <span className="site-field-error" role="alert">{t(`siteOriginForwarding:failover.${backupError.key}`, { line: backupError.line })}</span> : null}
        <FormRow label={t('siteOriginForwarding:fields.failbackMode')} labelId="site-failback-mode-label"
          help={t((originPool.failback_mode ?? 'auto') === 'manual' ? 'siteOriginForwarding:failover.failbackManualHelp' : 'siteOriginForwarding:failover.failbackAutoHelp')}>
          <Radio.Group aria-labelledby="site-failback-mode-label" disabled={originReadOnly} value={originPool.failback_mode ?? 'auto'}
            onChange={(event) => onOriginChange({ ...originPool, failback_mode: event.target.value as OriginFailbackMode })}
            options={[{ value: 'auto', label: t('siteOriginForwarding:failover.failbackAuto') }, { value: 'manual', label: t('siteOriginForwarding:failover.failbackManual') }]} />
        </FormRow>
        </div>
        </div>
      </section>

      <section className="site-basic-section site-basic-origin-rules">
        <div className="site-basic-title-line"><h3>{t('edit.basic.sections.originRules')}</h3><span>{t('edit.basic.help.originRules')}</span></div>
        {/* 负载方式卡片占满整行一排放下；条件源站与健康检查（原「源站可用性」单独一卡）并排 */}
        <FormRow label={t('edit.basic.fields.balanceMethod')} tip={t(`edit.basic.balanceChoice.${originPool.balance_method}.detail`)}>
          <BalanceMethodChoices disabled={originReadOnly} value={originPool.balance_method} onChange={changeBalance} />
        </FormRow>
        <BalanceKeyFields pool={originPool} readOnly={originReadOnly} onChange={onOriginChange} />
        <div className="site-form-inline-row">
          <FormRow label={t('edit.basic.fields.conditionalOrigin')} tip={t('edit.basic.help.conditionalOrigin')}>
            <Button onClick={() => goToTab('origin', true)}>{t('edit.basic.actions.configure')}</Button>
          </FormRow>
          <FormRow label={t('edit.basic.fields.healthCheck')} tip={t('edit.basic.help.healthCheck')} help={enabledOrigins < 2 ? t('edit.basic.help.healthCheckRequiresOrigins') : undefined}>
            <Switch aria-label={t('edit.basic.fields.healthCheck')} checked={healthCheckEnabled} disabled={originReadOnly || enabledOrigins < 2} onChange={(checked) => onOriginChange({ ...originPool, failover_tries: checked ? enabledOrigins : 1 })} />
          </FormRow>
        </div>
      </section>

      {accessToken ? <SiteOriginStatusCard siteId={detail.id} accessToken={accessToken} canManage={canManageOrigins} /> : null}
      </section>

      <Modal title={t('edit.basic.modals.domains')} open={domainsOpen} width={MODAL_WIDTH.S} onCancel={() => setDomainsOpen(false)}
        footer={<ModalFooter okText={t('actions.confirm')} cancelText={t('actions.cancel')} onCancel={() => setDomainsOpen(false)} onOk={() => { updateDomains(domainsDraft); setDomainsOpen(false) }} />}>
        <Input.TextArea aria-label={t('edit.basic.aria.batchDomains')} autoSize={{ minRows: 6, maxRows: 12 }} value={domainsDraft} onChange={(event) => setDomainsDraft(event.target.value)} />
        <p className="site-basic-modal-help">{t('edit.basic.help.domains')}</p>
      </Modal>

      <SiteCnameChangeModal key={`${detail.id}:${cnameSessionEpoch}`} open={cnameOpen} detail={{ ...detail, basic: value }}
        disabled={readOnly || cnameReadOnly || !canManageDNS} accessToken={accessToken}
        onClose={() => setCnameOpen(false)} onSaved={onCnameLabelSaved} />

      <Modal className="site-origin-modal" title={editingOrigin === null ? t('edit.basic.origin.addTitle') : t('edit.basic.origin.editTitle')} open={originOpen} width={MODAL_WIDTH.S} onCancel={closeOrigin}
        footer={<ModalFooter okText={t('actions.confirm')} cancelText={t('actions.cancel')} okDisabled={originReadOnly || !originDraft.host.trim()} onCancel={closeOrigin} onOk={saveOrigin} />}>
        <div className="site-basic-modal-fields">
          <label><span>{t('edit.basic.fields.sourceAddress')}</span><Input aria-label={t('edit.basic.fields.sourceAddress')} disabled={originReadOnly} value={originDraft.host} placeholder={t('edit.basic.origin.hostPlaceholder')} onChange={(event) => setOriginDraft({ ...originDraft, host: event.target.value })} /></label>
          <label className="site-basic-modal-switch"><span>{t('edit.basic.fields.portInherited')}</span><Switch aria-label={t('edit.basic.fields.portInherited')} disabled={originReadOnly} checked={originDraft.port_inherited ?? false} onChange={(inherited) => setOriginDraft({ ...originDraft, port_inherited: inherited, port: inherited ? inheritedOriginPort(originPool) : originDraft.port })} /></label>
          <label><span>{t('edit.basic.fields.port')}</span><InputNumber aria-label={t('edit.basic.aria.originPort')} disabled={originReadOnly || (originDraft.port_inherited ?? false)} min={1} max={65535} value={originDraft.port_inherited ? inheritedOriginPort(originPool) : originDraft.port} onChange={(port) => setOriginDraft({ ...originDraft, port: port ?? 80 })} /></label>
          {originDraft.port_inherited ? <p className="site-basic-modal-help">{t('edit.basic.help.portInherited', { port: inheritedOriginPort(originPool) })}</p> : null}
          <label><span>{t('edit.basic.fields.weight')}</span><InputNumber aria-label={t('edit.basic.aria.originWeight')} disabled={originReadOnly} min={1} max={100} value={originDraft.weight} aria-describedby="site-origin-draft-share site-origin-draft-weight-help" onChange={(weight) => setOriginDraft({ ...originDraft, weight: weight ?? 1 })} /></label>
          <p id="site-origin-draft-share" className="site-basic-weight-share" aria-live="polite">{draftShare}</p>
          <p id="site-origin-draft-weight-help" className="site-basic-modal-help">{tW('help')}</p>
          <label className="site-basic-modal-switch"><span>{t('edit.basic.fields.status')}</span><Switch aria-label={t('edit.basic.aria.originStatus')} disabled={originReadOnly} checked={originDraft.enabled} onChange={(enabled) => setOriginDraft({ ...originDraft, enabled })} /></label>
          <label><span>{t('siteOriginForwarding:fields.maxConns')}</span><InputNumber aria-label={t('siteOriginForwarding:fields.maxConns')} disabled={originReadOnly} min={0} max={100000} precision={0} value={originDraft.max_conns ?? 0} onChange={(maxConns) => setOriginDraft({ ...originDraft, max_conns: maxConns ?? 0 })} /></label>
          <p className="site-basic-modal-help">{t('siteOriginForwarding:help.maxConns')}</p>
        </div>
      </Modal>
    </div>
  )
}
