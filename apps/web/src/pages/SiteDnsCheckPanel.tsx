import { useEffect, useMemo, useRef, useState } from 'react'
import { Button, Input, Select, Space, Tag, type TableColumnsType } from 'antd'
import { Copy } from 'lucide-react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { FeedbackWhen, IdOrNameInput, useFeedbackMessage, useLiveApply, Pagination, Table } from '@cdnca/ui'

import { ApiError } from '../api/auth'
import { dnsApi, ownDNSProviders } from '../api/dns'
import { siteDefaultsApi } from '../api/siteDefaults'
import { sitesApi, type SiteAutoDNSStatus, type SiteListItem, type SiteListResponse } from '../api/sites'
import { useSessionStore } from '../auth/session'
import '../i18n/siteListTabs'
import { siteSearch } from './idNameSources'
import { useNamedRowSelection } from '../components/namedRowSelection'
import './SiteDnsCheckPanel.css'

// 平台生成、自动写入与公网检测是独立事实，按当前域名展示，不以历史写入任务推断公网状态。

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const siteIDList = (text: string) => text.split(/[\s,，]+/).filter(Boolean)
const allUUIDs = (text: string) => { const ids = siteIDList(text); return ids.length > 0 && ids.every((id) => uuidPattern.test(id)) }

type Row = { key: string; index: number; site: SiteListItem; domain: string; code?: string }
type Filter = 'all' | 'failed' | 'unconfigured' | 'pending'
type SyncCheck = { site: SiteListItem; generation: number; providerID: string; expiresAt: number }

// DC-UX-DETAIL-01（审测卡 12）：详细检测带着被点的域名与它的解析事实进入，返回时恢复筛选和页码。
export interface SiteDnsCheckContext {
  siteID: string
  siteDisplayID: string
  domain: string
  cname: string
  provider: { id: string; name: string } | null
  task: { state: 'pending' | 'done' | 'failed'; code?: string; attempts: number; updatedAt: string } | null
  resolve: 'done' | 'failed' | 'pending' | 'none'
  back: { filter: Filter; page: number; limit: number; search: { domain: string; siteIds: string } }
}

const domainKey = (domain: string) => domain.toLowerCase().replace(/\.$/u, '')

function resolveState(site: SiteListItem, domain: string, checking = false): SiteDnsCheckContext['resolve'] {
  if (checking) return 'pending'
  if (!site.cname.trim()) return 'none'
  const check = site.access_readiness?.checks.find((item) => item.code === 'dns_resolved')
  if (!check?.checked_at) return 'none'
  const result = check.domain_results?.find((item) => domainKey(item.domain) === domainKey(domain))
  return result ? result.code ? 'failed' : 'done' : 'none'
}

function autoDNSState(site: SiteListItem, domain: string): SiteDnsCheckContext['resolve'] {
  const task = site.auto_dns
  if (!task) return 'none'
  if (task.state === 'pending') return 'pending'
  const result = task.results.find((item) => domainKey(item.domain) === domainKey(domain))
  if (result) return result.code ? 'failed' : 'done'
  return 'none'
}

type Props = {
  onConfigureDnsApi: () => void
  restore?: SiteDnsCheckContext['back']
}

export default function SiteDnsCheckPanel(props: Props) {
  const principal = useSessionStore((state) => state.principal)
  const epoch = useSessionStore((state) => state.sessionEpoch)
  return <SiteDnsCheckTable key={JSON.stringify([principal?.scope_id, principal?.user_id, epoch])} {...props} />
}

function SiteDnsCheckTable({ onConfigureDnsApi, restore }: Props) {
  const { t } = useTranslation('siteListTabs')
  const namedRows = useNamedRowSelection()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const principal = useSessionStore((state) => state.principal)
  const sessionEpoch = useSessionStore((state) => state.sessionEpoch)
  const [readDenied, setReadDenied] = useState(false)
  const [syncDenied, setSyncDenied] = useState(false)
  const canRead = Boolean(principal?.permissions.includes('sites.read') && !readDenied)
  const canReadDNS = Boolean(principal?.permissions.includes('dns.read'))
  const canSync = canRead && !syncDenied && Boolean(principal?.permissions.includes('sites.manage') && principal.permissions.includes('dns.manage'))
  // 同步只接受网站所属用户的 DNS 账号；平台管理员的账号列表是平台自己的，不给选，按网站原账号重试。
  const tenantScope = principal?.scope_kind === 'tenant'
  const [page, setPage] = useState(restore?.page ?? 1)
  const [limit, setLimit] = useState(restore?.limit ?? 10)
  const [filter, setFilter] = useState<Filter>(restore?.filter ?? 'all')
  const [domainDraft, setDomainDraft] = useState(restore?.search.domain ?? '')
  const [siteIdDraft, setSiteIdDraft] = useState(restore?.search.siteIds ?? '')
  const [search, setSearch] = useState(restore?.search ?? { domain: '', siteIds: '' })
  const [selected, setSelected] = useState<string[]>([])
  const [provider, setProvider] = useState<string | undefined>()
  const [syncing, setSyncing] = useState(false)
  const [syncingSites, setSyncingSites] = useState<string[]>([])
  const [checkingSites, setCheckingSites] = useState<string[]>([])
  const [checkCooldowns, setCheckCooldowns] = useState<Record<string, number>>({})
  const [notice, setNotice] = useState<string | null>(null)
  const [messageApi, messageContext] = useFeedbackMessage()
  const active = useRef(true)
  const pendingChecks = useRef(new Set<string>())
  const pendingSyncs = useRef(new Set<string>())
  const syncChecks = useRef(new Map<string, SyncCheck>())
  const pollUntil = useRef(0)
  useEffect(() => { active.current = true; return () => { active.current = false } }, [])
  useEffect(() => {
    const expiries = Object.values(checkCooldowns)
    if (!expiries.length) return
    const timer = window.setTimeout(() => {
      setCheckCooldowns((current) => Object.fromEntries(Object.entries(current).filter(([, until]) => until > Date.now())))
    }, Math.max(0, Math.min(...expiries) - Date.now()) + 20)
    return () => window.clearTimeout(timer)
  }, [checkCooldowns])

  // 域名/网站ID 边输入边生效（400ms 防抖、输入法组字中不生效）；
  // 网站ID 也可输入域名或展示 ID，从联想中选中按网站 UUID 过滤。
  const draftSearch = { domain: domainDraft.trim(), siteIds: siteIdDraft.trim() }
  const applySearch = (next: typeof draftSearch) => { setPage(1); setSearch(next) }
  useLiveApply(draftSearch, search, applySearch)
  const submitSearch = () => {
    if (JSON.stringify(draftSearch) !== JSON.stringify(search)) applySearch(draftSearch)
    else void query.refetch()
  }
  const token = (...permissions: string[]) => {
    const state = useSessionStore.getState()
    return active.current && !readDenied && (!permissions.includes('dns.manage') || !syncDenied) &&
      state.status === 'authenticated' && state.sessionEpoch === sessionEpoch &&
      state.principal?.scope_id === principal?.scope_id && state.accessToken &&
      permissions.every((permission) => state.principal?.permissions.includes(permission)) ? state.accessToken : null
  }
  const siteOptions: ReturnType<typeof siteSearch> = async (text, signal) => {
    const accessToken = token('sites.read')
    if (!accessToken || signal.aborted) return []
    const result = await siteSearch(accessToken, 'id')(text, signal)
    return token('sites.read') ? result : []
  }
  const queryPrefix = ['site-dns-check', principal?.scope_id, sessionEpoch] as const
  const query = useQuery({
    queryKey: [...queryPrefix, page, limit, search],
    enabled: canRead,
    retry: false,
    refetchOnWindowFocus: true,
    refetchInterval: (current) => token('sites.read') && Date.now() < pollUntil.current && !current.state.error &&
      (syncChecks.current.size > 0 || current.state.data?.items.some((site) => site.cname_state === 'pending' || site.auto_dns?.state === 'pending')) ? 5000 : false,
    queryFn: async () => {
      const accessToken = token('sites.read')
      if (!accessToken) throw new ApiError('permission denied', 403, 'permission_denied')
      // 网站ID 全是 UUID 时按 site_ids，否则按 site（域名子串或展示 ID，与网站列表同一参数）。
      const byID = allUUIDs(search.siteIds)
      const result = await sitesApi.list(accessToken, { page, limit, domain: search.domain || undefined,
        site_ids: byID ? siteIDList(search.siteIds).join(',').toLowerCase() : undefined, site: !byID && search.siteIds ? search.siteIds : undefined })
      if (!token('sites.read')) throw new ApiError('permission denied', 403, 'permission_denied')
      return result
    },
  })
  const providers = useQuery({
    queryKey: ['site-dns-check-providers', principal?.scope_id, sessionEpoch],
    enabled: canSync && canReadDNS && tenantScope,
    retry: false,
    queryFn: async () => {
      const accessToken = token('dns.read')
      if (!accessToken) throw new ApiError('permission denied', 403, 'permission_denied')
      const result = await dnsApi.list(accessToken)
      if (!token('sites.read', 'dns.read')) throw new ApiError('permission denied', 403, 'permission_denied')
      return result
    },
  })
  useEffect(() => {
    if (query.error instanceof ApiError && (query.error.status === 401 || query.error.status === 403)) setReadDenied(true)
  }, [query.error])

  const rows = useMemo<Row[]>(() => {
    const result: Row[] = []
    for (const site of canRead ? query.data?.items ?? [] : []) {
      const domains = site.domains?.length ? site.domains : [site.domain]
      for (const domain of domains) {
        const code = site.auto_dns?.results.find((item) => domainKey(item.domain) === domainKey(domain))?.code
        result.push({ key: `${site.id}:${domain}`, index: result.length + 1, site, domain, code })
      }
    }
    return result
  }, [canRead, query.data])
  const counts = {
    all: rows.length,
    failed: rows.filter((row) => resolveState(row.site, row.domain, checkingSites.includes(row.site.id)) === 'failed').length,
    unconfigured: rows.filter((row) => !row.site.auto_dns).length,
    pending: rows.filter((row) => resolveState(row.site, row.domain, checkingSites.includes(row.site.id)) === 'pending').length,
  }
  const visible = rows.filter((row) => filter === 'all' ||
    (filter === 'unconfigured' ? !row.site.auto_dns : resolveState(row.site, row.domain, checkingSites.includes(row.site.id)) === filter))

  const failureText = (task: SiteAutoDNSStatus | null | undefined, code?: string) => {
    const value = code ?? task?.failure_code ?? ''
    const base = value.replace(/^retries_exhausted:/u, '')
    return t(`dnsCheck.failure.${base}`, { defaultValue: t('dnsCheck.failure.other', { code: value }) })
  }

  const updateSite = (site: SiteListItem, changes: Partial<Pick<SiteListItem, 'access_readiness' | 'auto_dns'>>) => {
    const update = (current: SiteListResponse | undefined) => current ? { ...current, items: current.items.map((item) =>
      item.id === site.id && item.cname === site.cname && JSON.stringify(item.domains) === JSON.stringify(site.domains)
        ? { ...item, ...changes } : item) } : current
    queryClient.setQueriesData<SiteListResponse>({ queryKey: queryPrefix }, update)
    queryClient.setQueriesData<SiteListResponse>({ predicate: (current) => {
      const owner = current.queryKey[1]
      return current.queryKey[0] === 'sites' && Array.isArray(owner) && owner[0] === principal?.scope_kind &&
        owner[1] === principal?.scope_id && owner[3] === principal?.user_id && owner[4] === sessionEpoch
    } }, update)
  }

  const checkNow = async (site: SiteListItem) => {
    const accessToken = token('sites.read')
    if (!accessToken || pendingChecks.current.has(site.id) || (checkCooldowns[site.id] ?? 0) > Date.now()) return
    pendingChecks.current.add(site.id)
    setCheckingSites([...pendingChecks.current])
    setNotice(null)
    try {
      const readiness = await sitesApi.checkAccess(accessToken, site.id)
      if (!token('sites.read')) return
      updateSite(site, { access_readiness: readiness })
      setCheckCooldowns((current) => ({ ...current, [site.id]: Date.now() + 60_000 }))
      await queryClient.invalidateQueries({ queryKey: queryPrefix })
    } catch (error) {
      if (!token('sites.read')) return
      if (error instanceof ApiError && error.status === 429) {
        const seconds = error.retryAfter ?? 60
        setCheckCooldowns((current) => ({ ...current, [site.id]: Date.now() + seconds * 1000 }))
        setNotice(t('dnsCheck.throttled', { seconds }))
      } else if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
        setReadDenied(true)
        setNotice(t('dnsCheck.permissionDenied'))
      } else setNotice(t('dnsCheck.checkFailed'))
    } finally {
      pendingChecks.current.delete(site.id)
      if (active.current) setCheckingSites([...pendingChecks.current])
    }
  }

  // 只观察本轮手动同步；旧任务、变更目标或过期任务不能触发新的公网检测。
  useEffect(() => {
    const now = Date.now()
    for (const [id, marker] of syncChecks.current) {
      if (!token('sites.read') || marker.expiresAt <= now) { syncChecks.current.delete(id); continue }
      const site = query.data?.items.find((item) => item.id === id)
      if (!site) continue
      const task = site.auto_dns
      if (site.cname !== marker.site.cname || site.domain !== marker.site.domain ||
        JSON.stringify(site.domains) !== JSON.stringify(marker.site.domains) || !task || !task.generation) {
        syncChecks.current.delete(id)
        continue
      }
      if (task.generation < marker.generation) continue
      if (task.generation !== marker.generation || task.provider_id !== marker.providerID || task.state === 'failed') {
        syncChecks.current.delete(id)
        continue
      }
      if (task.state !== 'done' || pendingChecks.current.has(id) || (checkCooldowns[id] ?? 0) > now) continue
      syncChecks.current.delete(id)
      void checkNow(site)
    }
    const expiries = [...syncChecks.current.values()].map((marker) => marker.expiresAt)
    if (!expiries.length) return
    const timer = window.setTimeout(() => {
      for (const [id, marker] of syncChecks.current) if (marker.expiresAt <= Date.now()) syncChecks.current.delete(id)
    }, Math.max(0, Math.min(...expiries) - Date.now()) + 1)
    return () => window.clearTimeout(timer)
  })

  const copyTarget = async (cname: string) => {
    try {
      await navigator.clipboard.writeText(cname)
    } catch {
      if (active.current) setNotice(t('dnsCheck.copyFailed'))
    }
  }

  // 同站多个域名共用一个手动同步请求；不自动重试永久错误，不跨身份继续批量写入。
  const sync = async (sites: SiteListItem[]) => {
    if (!token('sites.read', 'sites.manage', 'dns.manage')) return
    if (provider && (!canReadDNS || !ownDNSProviders(providers.data?.items ?? []).some((item) => item.id === provider && item.status === 'verified'))) {
      setNotice(t('dnsCheck.providerUnavailable'))
      return
    }
    const targets = [...new Map(sites.map((site) => [site.id, site])).values()].filter((site) => !pendingSyncs.current.has(site.id))
    if (!targets.length) return
    for (const site of targets) { pendingSyncs.current.add(site.id); syncChecks.current.delete(site.id) }
    setSyncingSites([...pendingSyncs.current])
    setNotice(null)
    const selectedProvider = tenantScope ? provider : undefined
    let failed = 0
    let permissionDenied = false
    for (const site of targets) {
      const accessToken = token('sites.read', 'sites.manage', 'dns.manage')
      if (!accessToken) break
      try {
        const task = await siteDefaultsApi.syncAutoDNS(accessToken, site.id, selectedProvider ?? site.auto_dns?.provider_id)
        if (!token('sites.read', 'sites.manage', 'dns.manage')) break
        pollUntil.current = Date.now() + 60_000
        if (typeof task.generation === 'number' && Number.isSafeInteger(task.generation) && task.generation > 0) {
          syncChecks.current.set(site.id, { site, generation: task.generation, providerID: task.provider_id, expiresAt: pollUntil.current })
        } else syncChecks.current.delete(site.id)
        updateSite(site, { auto_dns: task })
      } catch (error) {
        if (!token('sites.read', 'sites.manage', 'dns.manage')) break
        failed++
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
          setSyncDenied(true)
          permissionDenied = true
          break
        }
      }
    }
    for (const site of targets) pendingSyncs.current.delete(site.id)
    if (!token('sites.read', 'sites.manage', 'dns.manage')) return
    setSyncingSites([...pendingSyncs.current])
    setSelected([])
    if (permissionDenied) setNotice(t('dnsCheck.syncPermissionDenied'))
    else if (failed) setNotice(t('dnsCheck.syncFailed', { count: failed }))
    else void messageApi.success(t('dnsCheck.synced', { count: targets.length }))
    await queryClient.invalidateQueries({ queryKey: queryPrefix })
  }

  const columns: TableColumnsType<Row> = [
    { title: t('dnsCheck.columns.id'), dataIndex: 'index', width: 70 },
    { title: t('dnsCheck.columns.siteId'), key: 'site', width: 90, render: (_, row) => row.site.display_id },
    { title: t('dnsCheck.columns.domain'), dataIndex: 'domain', ellipsis: true },
    { title: t('dnsCheck.columns.cname'), key: 'cname', width: 230, render: (_, row) => row.site.cname ? (
      <span className="site-dns-check-target"><span title={row.site.cname}>{row.site.cname}</span>
        <Button type="text" size="small" aria-label={t('dnsCheck.copyTarget')} icon={<Copy size={13} aria-hidden="true" />}
          onClick={() => void copyTarget(row.site.cname)} /></span>
    ) : '-' },
    { title: t('dnsCheck.columns.generation'), key: 'generation', width: 100, render: (_, row) => {
      const state = row.site.cname_state ?? (row.site.cname ? 'unknown' : 'none')
      return <Tag color={state === 'done' ? 'success' : state === 'failed' ? 'error' : state === 'pending' ? 'processing' : 'default'}
        title={row.site.cname_failure_code || row.site.cname_pending_code || undefined}>{t(`dnsCheck.generation.${state}`)}</Tag>
    } },
    { title: t('dnsCheck.columns.automatic'), key: 'automatic', width: 100, render: (_, row) => {
      const state = autoDNSState(row.site, row.domain)
      return <Tag color={state === 'done' ? 'success' : state === 'failed' ? 'error' : state === 'pending' ? 'processing' : 'default'}
        title={state === 'failed' ? failureText(row.site.auto_dns, row.code) : undefined}>{t(`dnsCheck.task.${state === 'none' && row.site.auto_dns ? 'unconfirmed' : state}`)}</Tag>
    } },
    {
      title: t('dnsCheck.columns.resolve'), key: 'resolve', width: 130,
      render: (_, row) => {
        const state = resolveState(row.site, row.domain, checkingSites.includes(row.site.id))
        const color = state === 'done' ? 'success' : state === 'failed' ? 'error' : state === 'pending' ? 'processing' : 'default'
        const check = row.site.access_readiness?.checks.find((item) => item.code === 'dns_resolved')
        const result = check?.domain_results?.find((item) => domainKey(item.domain) === domainKey(row.domain))
        const reason = result?.code ? t(`dnsCheck.publicFailure.${result.code}`, { defaultValue: t('dnsCheck.publicFailure.other') }) : ''
        return <Tag color={color} title={[reason, ...(result?.observed ?? []), check?.checked_at].filter(Boolean).join(' · ') || undefined}>{t(`dnsCheck.resolve.${state}`)}</Tag>
      },
    },
    {
      title: t('dnsCheck.columns.dnsApi'), key: 'dnsApi', width: 150, ellipsis: true,
      render: (_, row) => row.site.auto_dns ? row.site.auto_dns.provider_name : <Tag color="warning">{t('dnsCheck.dnsApi.unconfigured')}</Tag>,
    },
    {
      title: t('dnsCheck.columns.actions'), key: 'actions', width: 250,
      // 详细检测路由只给租户（RoleRoute user），平台管理员不显示，避免点进 404。
      render: (_, row) => <div className="site-dns-check-row-actions">
        {canRead ? <Button type="link" size="small" aria-label={t('dnsCheck.checkNow')} loading={checkingSites.includes(row.site.id)}
          disabled={checkingSites.includes(row.site.id) || (checkCooldowns[row.site.id] ?? 0) > Date.now()}
          title={(checkCooldowns[row.site.id] ?? 0) > Date.now() ? t('dnsCheck.throttled', { seconds: Math.ceil((checkCooldowns[row.site.id]! - Date.now()) / 1000) }) : undefined}
          onClick={() => void checkNow(row.site)}>{t('dnsCheck.checkNow')}</Button> : null}
        {canSync && row.site.auto_dns?.state === 'failed' ? <Button type="link" size="small" aria-label={t('dnsCheck.retrySync')} loading={syncingSites.includes(row.site.id)}
          disabled={syncingSites.includes(row.site.id)} onClick={() => void sync([row.site])}>{t('dnsCheck.retrySync')}</Button> : null}
        {principal?.scope_kind === 'tenant' && canReadDNS ? (
        <Button type="link" size="small" onClick={() => {
          const task = row.site.auto_dns
          const context: SiteDnsCheckContext = {
            siteID: row.site.id, siteDisplayID: String(row.site.display_id), domain: row.domain, cname: row.site.cname,
            provider: task ? { id: task.provider_id, name: task.provider_name } : null,
            task: task ? { state: task.state, code: row.code ?? task.failure_code ?? undefined, attempts: task.attempts,
              updatedAt: task.updated_at } : null,
            resolve: resolveState(row.site, row.domain, checkingSites.includes(row.site.id)), back: { filter, page, limit, search },
          }
          navigate(`/site/${row.site.id}/dns-reconcile`, { state: { dnsCheck: context } })
        }}>{t('dnsCheck.detail')}</Button>
      ) : null}</div>,
    },
  ]

  const filters: Array<{ key: Filter; label: string }> = [
    { key: 'all', label: t('dnsCheck.filters.all') },
    { key: 'failed', label: t('dnsCheck.filters.failed') },
    { key: 'unconfigured', label: t('dnsCheck.filters.unconfigured') },
    { key: 'pending', label: t('dnsCheck.filters.pending') },
  ]

  return (
    <section className="site-dns-check-panel" aria-label={t('dnsCheck.columns.resolve')}>
      {messageContext}
      <div className="site-dns-check-toolbar">
        {canSync ? (
          <Space size={8}>
            <Button type="primary" loading={syncing} disabled={selected.length === 0 || syncingSites.length > 0} onClick={() => {
              setSyncing(true)
              void sync(rows.filter((row) => selected.includes(row.key)).map((row) => row.site)).finally(() => { if (active.current) setSyncing(false) })
            }}>{t('dnsCheck.sync')}</Button>
            {tenantScope && canReadDNS ? <Select allowClear className="site-dns-check-provider" aria-label={t('dnsCheck.columns.dnsApi')}
              placeholder={t('dnsCheck.columns.dnsApi')} value={provider} onChange={setProvider} loading={providers.isFetching}
              options={ownDNSProviders(providers.data?.items ?? []).filter((item) => item.status === 'verified').map((item) => ({ value: item.id, label: item.name }))} /> : null}
            {selected.length === 0 ? <span className="site-dns-check-hint">{t('dnsCheck.syncHint')}</span> : null}
          </Space>
        ) : null}
        <Space.Compact className="site-dns-check-search">
          <Button tabIndex={-1} className="site-dns-check-addon">{t('dnsCheck.search.domain')}</Button>
          <Input aria-label={t('dnsCheck.search.domain')} value={domainDraft} placeholder={t('dnsCheck.search.domainPlaceholder')}
            onChange={(event) => setDomainDraft(event.target.value)} onPressEnter={submitSearch} />
        </Space.Compact>
        <Space.Compact className="site-dns-check-search">
          <Button tabIndex={-1} className="site-dns-check-addon">{t('dnsCheck.search.siteId')}</Button>
          <IdOrNameInput aria-label={t('dnsCheck.search.siteId')} value={siteIdDraft} placeholder={t('dnsCheck.search.siteIdPlaceholder')}
            freeText isId={allUUIDs} search={allUUIDs(siteIdDraft) ? undefined : siteOptions}
            onChange={setSiteIdDraft} onPressEnter={submitSearch} />
        </Space.Compact>
        <Button type="text" onClick={() => { setDomainDraft(''); setSiteIdDraft(''); setPage(1); setSearch({ domain: '', siteIds: '' }) }}>
          {t('dnsCheck.search.clear')}
        </Button>
      </div>
      <div className="site-dns-check-stats" role="group" aria-label={t('dnsCheck.stats')}>
        {filters.map((item) => (
          <button key={item.key} type="button" aria-pressed={filter === item.key} className={filter === item.key ? 'is-active' : undefined}
            onClick={() => setFilter(item.key)}>
            {item.label} <strong>{counts[item.key]}</strong>
          </button>
        ))}
        {counts.unconfigured > 0 && principal?.permissions.includes('dns.read') ? (
          <Button type="link" size="small" onClick={onConfigureDnsApi}>{t('dnsCheck.filters.configure')}</Button>
        ) : null}
        <span className="site-dns-check-scope">{t('dnsCheck.stats')}</span>
      </div>
      {notice ? <FeedbackWhen title={notice} onClose={() => setNotice(null)} /> : null}
      {!canRead && !notice ? <FeedbackWhen title={t('dnsCheck.permissionDenied')} /> : null}
      {providers.error ? <FeedbackWhen title={t('dnsCheck.providerUnavailable')} /> : null}
      {query.error && canRead ? <FeedbackWhen title={t('defaults.errors.loadFailed')}
        action={<Button size="small" onClick={() => void query.refetch()}>{t('defaults.actions.retry')}</Button>} /> : null}
      <Table rowKey="key" size="small" columns={columns} dataSource={visible} pagination={false} scroll={{ x: 1200 }}
        loading={canRead && (query.isPending || query.isFetching)} locale={{ emptyText: canRead && query.isPending ? ' ' : t('dnsCheck.empty') }}
        rowSelection={canSync ? namedRows<Row>({ selectedRowKeys: selected, onChange: (keys) => setSelected(keys.map(String)) }, (row) => row.domain, t('dnsCheck.selectionScope')) : undefined} />
      <div className="identity-pagination">
        <Pagination current={page} pageSize={limit} total={query.data?.total ?? 0} showSizeChanger pageSizeOptions={[10, 20, 50]}
          showTotal={(count) => t('dnsCheck.total', { count })}
          onChange={(next, size) => { setPage(size === limit ? next : 1); setLimit(size) }} />
      </div>
    </section>
  )
}
