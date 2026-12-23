import { act, fireEvent, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { focusManager } from '@tanstack/react-query'
import { Route, Routes, useLocation } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { ApiError } from '../api/auth'
import { dnsApi, type DNSProvider } from '../api/dns'
import { siteDefaultsApi } from '../api/siteDefaults'
import { sitesApi, type SiteAccessReadiness, type SiteListItem } from '../api/sites'
import { resetSessionStore, useSessionStore } from '../auth/session'
import i18n from '../i18n'
import SiteDnsCheckPanel, { type SiteDnsCheckContext } from '../pages/SiteDnsCheckPanel'
import { authResponse, principal } from '../test/fixtures'
import { renderWithProviders } from '../test/render'

// DC-UX-DETAIL-01（审测卡 12）：详细检测带着被点的域名、CNAME、DNS 账号和最近任务进入；
// 返回解析检测时恢复筛选和页码。
const site: SiteListItem = {
  id: '9f9f9f9f-9f9f-4f9f-8f9f-9f9f9f9f9f9f', display_id: '12', version: 3,
  owner: { id: 'tenant-1', display_id: '2', display_name: 'tenant' },
  domain: 'a.example.com', domains: ['a.example.com', 'b.example.com'], listen_ports: ['80'], origins: ['192.0.2.10:443'],
  cname: 'abc.cdn.example.net', cname_state: 'done', https_enabled: false,
  package: null, group_name: null, region: null, status: 'active',
  listener_state: { ipv6_desired_enabled: false, ipv6_runtime_state: 'disabled' },
  lock: { locked: false, reason: null, locked_at: null, operator: null },
  created_at: '2026-10-27T00:00:00Z',
  auto_dns: {
    provider_id: '55555555-5555-4555-8555-555555555555', provider_name: 'own-cloudflare', state: 'failed',
    failure_code: 'dns_provider_unavailable', attempts: 2, results: [{ domain: 'a.example.com' }, { domain: 'b.example.com', code: 'zone_not_hosted' }],
    updated_at: '2026-10-27T01:00:00Z',
  },
  access_readiness: publicDNS([{ domain: 'a.example.com' }, { domain: 'b.example.com', code: 'dns_points_elsewhere', observed: ['old.example.net'] }]),
}

function publicDNS(results: Array<{ domain: string; code?: string; observed?: string[] }>, checkedAt: string | null = '2026-12-10T01:00:00Z'): SiteAccessReadiness {
  return { state: 'pending', checks: [{ code: 'dns_resolved', ok: results.every((item) => !item.code), detail: 'not_checked',
    checked_at: checkedAt, domain_results: results }] }
}

function syncTask(state: 'pending' | 'done' | 'failed', generation = 2) {
  return { ...site.auto_dns!, state, generation, updated_at: '2026-12-10T02:00:00Z',
    results: site.domains!.map((domain) => ({ domain })) }
}

function listOf(item: SiteListItem) {
  return { items: [item], total: 1, page: 1, limit: 10 }
}

function domainRow(domain: string): HTMLElement {
  return screen.getAllByText(domain)[0]!.closest('tr')!
}

function statusCell(row: HTMLElement, label: string): HTMLElement {
  const headers = screen.getAllByRole('columnheader')
  const index = headers.findIndex((cell) => cell.textContent === label)
  expect(index).toBeGreaterThanOrEqual(0)
  return within(row).getAllByRole('cell')[index]!
}

function allowManagement() {
  const actor = principal({ permissions: ['sites.read', 'sites.manage', 'dns.read', 'dns.manage'] })
  useSessionStore.getState().setSession(authResponse(actor), actor)
  vi.spyOn(dnsApi, 'list').mockResolvedValue({ items: [] })
}

function Probe() {
  const state = useLocation().state as { dnsCheck?: SiteDnsCheckContext } | null
  return <pre data-testid="context">{JSON.stringify(state?.dnsCheck ?? null)}</pre>
}

describe('SiteDnsCheckPanel detailed check', () => {
  beforeEach(async () => {
    resetSessionStore()
    await i18n.changeLanguage('zh-CN')
    const actor = principal({ permissions: ['sites.read', 'dns.read'] })
    useSessionStore.getState().setSession(authResponse(actor), actor)
  })

  it('passes the clicked domain and its facts to the detailed check', async () => {
    vi.spyOn(sitesApi, 'list').mockResolvedValue({ items: [site], total: 1, page: 1, limit: 10 })
    const user = userEvent.setup()
    renderWithProviders(<Routes>
      <Route path="/site/list" element={<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />} />
      <Route path="/site/:id/dns-reconcile" element={<Probe />} />
    </Routes>, ['/site/list'])
    const row = (await screen.findAllByText('b.example.com'))[0]!.closest('tr')!
    await user.click(within(row).getByRole('button', { name: '详细检测' }))
    const context = JSON.parse((await screen.findByTestId('context')).textContent!) as SiteDnsCheckContext
    expect(context).toMatchObject({
      siteID: site.id, domain: 'b.example.com', cname: 'abc.cdn.example.net',
      provider: { name: 'own-cloudflare' }, task: { state: 'failed', code: 'zone_not_hosted', attempts: 2 },
      resolve: 'failed', back: { filter: 'all', page: 1, limit: 10 },
    })
  })

  it('restores the filter, page and search it was left with', async () => {
    const list = vi.spyOn(sitesApi, 'list').mockResolvedValue({ items: [site], total: 30, page: 2, limit: 10 })
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined}
      restore={{ filter: 'failed', page: 2, limit: 10, search: { domain: 'example', siteIds: '' } }} />, ['/site/list'])
    await waitFor(() => expect(list).toHaveBeenCalledWith(expect.any(String),
      expect.objectContaining({ page: 2, limit: 10, domain: 'example' })))
    expect(screen.getByRole('textbox', { name: '域名' })).toHaveValue('example')
  })

  // 域名/网站ID 边输入边生效；网站ID 非 UUID 文本按 site（域名子串/展示 ID）查询。
  it('applies domain and site ID as typed, a non-UUID site ID by name', async () => {
    const list = vi.spyOn(sitesApi, 'list').mockResolvedValue({ items: [site], total: 1, page: 1, limit: 10 })
    const user = userEvent.setup()
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />, ['/site/list'])
    await screen.findAllByText('b.example.com')
    await user.type(screen.getByRole('textbox', { name: '域名' }), 'example')
    await waitFor(() => expect(list).toHaveBeenLastCalledWith(expect.any(String), expect.objectContaining({ domain: 'example', page: 1 })))
    const input = screen.getByRole('combobox', { name: '网站ID' })
    await user.type(input, 'a.exam')
    await waitFor(() => expect(list).toHaveBeenLastCalledWith(expect.any(String), expect.objectContaining({ domain: 'example', site: 'a.exam', site_ids: undefined })))
    expect(list).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({ domain: 'a.exam' }))
    const other = '11111111-1111-4111-8111-111111111111'
    for (const value of [site.id, `${site.id.toUpperCase()}，${other}`]) {
      list.mockClear()
      fireEvent.change(input, { target: { value } })
      await waitFor(() => expect(list).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({
        domain: 'example', site_ids: value === site.id ? site.id : `${site.id},${other}`, site: undefined,
      })))
      expect(list).toHaveBeenCalledTimes(1)
    }
  })

  it('shows public success despite an old failed write task and keeps the three stages separate', async () => {
    const resolved = { ...site, access_readiness: publicDNS(site.domains!.map((domain) => ({ domain }))) }
    vi.spyOn(sitesApi, 'list').mockResolvedValue({ items: [resolved], total: 1, page: 1, limit: 10 })
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('b.example.com')
    expect(statusCell(domainRow('a.example.com'), '平台生成')).toHaveTextContent('已生成')
    expect(statusCell(domainRow('a.example.com'), '自动写入')).toHaveTextContent('已完成')
    expect(statusCell(domainRow('b.example.com'), '自动写入')).toHaveTextContent('失败')
    expect(statusCell(domainRow('a.example.com'), '公网解析')).toHaveTextContent('解析正常')
    expect(statusCell(domainRow('b.example.com'), '公网解析')).toHaveTextContent('解析正常')
    expect(screen.getByRole('button', { name: '解析失败 0' })).toBeInTheDocument()
  })

  it('uses each public domain result and refuses results without a current check timestamp', async () => {
    vi.spyOn(sitesApi, 'list').mockResolvedValue({ items: [site], total: 1, page: 1, limit: 10 })
    const user = userEvent.setup()
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('b.example.com')
    expect(statusCell(domainRow('a.example.com'), '公网解析')).toHaveTextContent('解析正常')
    expect(statusCell(domainRow('b.example.com'), '公网解析')).toHaveTextContent('解析失败')
    await user.click(screen.getByRole('button', { name: '解析失败 1' }))
    expect(screen.queryByText('a.example.com')).not.toBeInTheDocument()
    expect(screen.getByText('b.example.com')).toBeInTheDocument()
  })

  it('does not turn successful provider writes or stale public results into public success', async () => {
    const unchecked = { ...site, auto_dns: null, access_readiness: publicDNS(site.domains!.map((domain) => ({ domain })), null) }
    vi.spyOn(sitesApi, 'list').mockResolvedValue({ items: [unchecked], total: 1, page: 1, limit: 10 })
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('a.example.com')
    expect(statusCell(domainRow('a.example.com'), '自动写入')).toHaveTextContent('未配置')
    expect(statusCell(domainRow('a.example.com'), '公网解析')).toHaveTextContent('未检测')
    expect(screen.queryByRole('button', { name: '重新同步' })).not.toBeInTheDocument()
  })

  it('checks once per site, updates both domain rows from the response, and copies the CNAME target', async () => {
    const checked = publicDNS(site.domains!.map((domain) => ({ domain })))
    const list = vi.spyOn(sitesApi, 'list').mockResolvedValueOnce({ items: [site], total: 1, page: 1, limit: 10 })
      .mockResolvedValue({ items: [{ ...site, access_readiness: checked }], total: 1, page: 1, limit: 10 })
    let finish!: (value: SiteAccessReadiness) => void
    const check = vi.spyOn(sitesApi, 'checkAccess').mockImplementation(() => new Promise((resolve) => { finish = resolve }))
    const user = userEvent.setup()
    const copy = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue()
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('b.example.com')
    await user.click(within(domainRow('a.example.com')).getByRole('button', { name: '复制 CNAME 目标' }))
    expect(copy).toHaveBeenCalledWith(site.cname)
    await user.click(within(domainRow('a.example.com')).getByRole('button', { name: '立即检测' }))
    expect(within(domainRow('b.example.com')).getByRole('button', { name: '立即检测' })).toBeDisabled()
    expect(statusCell(domainRow('b.example.com'), '公网解析')).toHaveTextContent('检测中')
    expect(screen.getByRole('button', { name: '检测中 2' })).toBeInTheDocument()
    await act(async () => finish(checked))
    await waitFor(() => expect(statusCell(domainRow('b.example.com'), '公网解析')).toHaveTextContent('解析正常'))
    expect(check).toHaveBeenCalledTimes(1)
    expect(check).toHaveBeenCalledWith('memory-only-access-token', site.id)
    await waitFor(() => expect(list).toHaveBeenCalledTimes(2))
  })

  it('allows a failed task to be retried manually with the original provider, once for all domain rows', async () => {
    allowManagement()
    vi.spyOn(sitesApi, 'list').mockResolvedValue({ items: [site], total: 1, page: 1, limit: 10 })
    let finish!: (value: NonNullable<SiteListItem['auto_dns']>) => void
    const sync = vi.spyOn(siteDefaultsApi, 'syncAutoDNS').mockImplementation(() => new Promise((resolve) => { finish = resolve }))
    const user = userEvent.setup()
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('b.example.com')
    await user.click(within(domainRow('b.example.com')).getByRole('button', { name: '重新同步' }))
    expect(sync).toHaveBeenCalledWith('memory-only-access-token', site.id, site.auto_dns!.provider_id)
    expect(within(domainRow('a.example.com')).getByRole('button', { name: '重新同步' })).toBeDisabled()
    await act(async () => finish({ ...site.auto_dns!, state: 'pending', results: [] }))
    expect(sync).toHaveBeenCalledTimes(1)
  })

  it('uses only a selected verified own DNS provider for a manual retry', async () => {
    allowManagement()
    const own = { id: 'own-provider', name: '自己的 DNS', status: 'verified', managed_by: 'tenant' } as DNSProvider
    vi.mocked(dnsApi.list).mockResolvedValue({ items: [own, { ...own, id: 'platform-provider', name: '平台账号', managed_by: 'platform' }] })
    vi.spyOn(sitesApi, 'list').mockResolvedValue({ items: [site], total: 1, page: 1, limit: 10 })
    const sync = vi.spyOn(siteDefaultsApi, 'syncAutoDNS').mockResolvedValue({ ...site.auto_dns!, state: 'pending', results: [] })
    const user = userEvent.setup()
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('b.example.com')
    await user.click(screen.getByRole('combobox', { name: 'DNS API' }))
    await user.click(await screen.findByText('自己的 DNS'))
    expect(screen.queryByText('平台账号')).not.toBeInTheDocument()
    await user.click(within(domainRow('b.example.com')).getByRole('button', { name: '重新同步' }))
    expect(sync).toHaveBeenCalledWith('memory-only-access-token', site.id, own.id)
  })

  it('keeps rate limiting per site and does not automatically repeat a throttled check', async () => {
    const other = { ...site, id: 'other-site', domain: 'other.example.com', domains: ['other.example.com'] }
    vi.spyOn(sitesApi, 'list').mockResolvedValue({ items: [site, other], total: 2, page: 1, limit: 10 })
    const error = new ApiError('throttled', 429, 'access_check_throttled')
    error.retryAfter = 40
    const check = vi.spyOn(sitesApi, 'checkAccess').mockRejectedValue(error)
    const user = userEvent.setup()
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('other.example.com')
    await user.click(within(domainRow('a.example.com')).getByRole('button', { name: '立即检测' }))
    expect(await screen.findByText('请在 40 秒后再次检测')).toBeInTheDocument()
    expect(within(domainRow('a.example.com')).getByRole('button', { name: '立即检测' })).toBeDisabled()
    expect(within(domainRow('b.example.com')).getByRole('button', { name: '立即检测' })).toBeDisabled()
    expect(within(domainRow('other.example.com')).getByRole('button', { name: '立即检测' })).toBeEnabled()
    expect(check).toHaveBeenCalledTimes(1)
  })

  it('re-enables both domain check buttons when their site cooldown expires', async () => {
    vi.spyOn(sitesApi, 'list').mockResolvedValue({ items: [site], total: 1, page: 1, limit: 10 })
    const error = new ApiError('throttled', 429, 'access_check_throttled')
    error.retryAfter = 2
    vi.spyOn(sitesApi, 'checkAccess').mockRejectedValue(error)
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('b.example.com')
    vi.useFakeTimers()
    try {
      await act(async () => { fireEvent.click(within(domainRow('a.example.com')).getByRole('button', { name: '立即检测' })) })
      expect(within(domainRow('a.example.com')).getByRole('button', { name: '立即检测' })).toBeDisabled()
      expect(within(domainRow('b.example.com')).getByRole('button', { name: '立即检测' })).toBeDisabled()
      await act(async () => { await vi.advanceTimersByTimeAsync(2050) })
      expect(within(domainRow('a.example.com')).getByRole('button', { name: '立即检测' })).toBeEnabled()
      expect(within(domainRow('b.example.com')).getByRole('button', { name: '立即检测' })).toBeEnabled()
    } finally { vi.useRealTimers() }
  })

  it('does not send management writes without both permissions or list without sites.read', async () => {
    const actor = principal({ permissions: ['sites.read', 'dns.read', 'dns.manage'] })
    useSessionStore.getState().setSession(authResponse(actor), actor)
    const list = vi.spyOn(sitesApi, 'list').mockResolvedValue({ items: [site], total: 1, page: 1, limit: 10 })
    const sync = vi.spyOn(siteDefaultsApi, 'syncAutoDNS')
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('b.example.com')
    expect(screen.queryByRole('button', { name: '重新同步' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: '同步解析' })).not.toBeInTheDocument()
    await act(async () => useSessionStore.getState().updatePrincipal({ permissions: [] }))
    expect(screen.queryByRole('button', { name: '立即检测' })).not.toBeInTheDocument()
    expect(sync).not.toHaveBeenCalled()
    expect(list).toHaveBeenCalledTimes(1)
  })

  it('ignores a check response from the old session after a scope switch', async () => {
    const nextSite = { ...site, cname: 'new.cdn.example.net', access_readiness: publicDNS([], null) }
    vi.spyOn(sitesApi, 'list').mockImplementation(async (token) => ({ items: [token === 'next-token' ? nextSite : site], total: 1, page: 1, limit: 10 }))
    let finish!: (value: SiteAccessReadiness) => void
    vi.spyOn(sitesApi, 'checkAccess').mockImplementation(() => new Promise((resolve) => { finish = resolve }))
    const user = userEvent.setup()
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('b.example.com')
    await user.click(within(domainRow('a.example.com')).getByRole('button', { name: '立即检测' }))
    const next = principal({ scope_id: 'other-scope', permissions: ['sites.read', 'dns.read'] })
    await act(async () => useSessionStore.getState().setSession({ ...authResponse(next), access_token: 'next-token' }, next))
    await screen.findAllByText('new.cdn.example.net')
    await act(async () => finish(publicDNS(site.domains!.map((domain) => ({ domain })))))
    expect(statusCell(domainRow('a.example.com'), '公网解析')).toHaveTextContent('未检测')
    expect(within(domainRow('a.example.com')).getByRole('button', { name: '立即检测' })).toBeEnabled()
  })

  it('shows pending before retained results, and requires a matching per-domain write result', async () => {
    const pending = { ...site, auto_dns: { ...site.auto_dns!, state: 'pending' as const } }
    const noResult = { ...site, id: 'missing-result', domain: 'missing.example.com', domains: ['missing.example.com'] }
    vi.spyOn(sitesApi, 'list').mockResolvedValue({ items: [pending, noResult], total: 2, page: 1, limit: 10 })
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('missing.example.com')
    expect(statusCell(domainRow('a.example.com'), '自动写入')).toHaveTextContent('执行中')
    expect(statusCell(domainRow('b.example.com'), '自动写入')).toHaveTextContent('执行中')
    expect(statusCell(domainRow('missing.example.com'), '自动写入')).toHaveTextContent('未确认')
    expect(statusCell(domainRow('a.example.com'), '公网解析')).toHaveTextContent('解析正常')
    expect(statusCell(domainRow('b.example.com'), '公网解析')).toHaveTextContent('解析失败')
  })

  it('does not infer public success from an aggregate result or a missing target', async () => {
    const aggregate = { ...site, access_readiness: { state: 'ready' as const,
      checks: [{ code: 'dns_resolved' as const, ok: true, detail: '', checked_at: '2026-12-10T01:00:00Z' }] } }
    const missingTarget = { ...site, id: 'missing-target', cname: '', domain: 'target.example.com', domains: ['target.example.com'],
      access_readiness: publicDNS([{ domain: 'target.example.com' }]) }
    vi.spyOn(sitesApi, 'list').mockResolvedValue({ items: [aggregate, missingTarget], total: 2, page: 1, limit: 10 })
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('target.example.com')
    expect(statusCell(domainRow('a.example.com'), '公网解析')).toHaveTextContent('未检测')
    expect(statusCell(domainRow('target.example.com'), '公网解析')).toHaveTextContent('未检测')
  })

  it('keeps failed detection visible without changing existing public evidence', async () => {
    vi.spyOn(sitesApi, 'list').mockResolvedValue({ items: [site], total: 1, page: 1, limit: 10 })
    const check = vi.spyOn(sitesApi, 'checkAccess').mockRejectedValue(new ApiError('offline', 0, 'network_error'))
    const user = userEvent.setup()
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('b.example.com')
    await user.click(within(domainRow('b.example.com')).getByRole('button', { name: '立即检测' }))
    expect(await screen.findByText('检测失败，请稍后重试')).toBeInTheDocument()
    expect(statusCell(domainRow('b.example.com'), '公网解析')).toHaveTextContent('解析失败')
    expect(check).toHaveBeenCalledTimes(1)
  })

  it('stops a bulk sync when the current permissions are revoked during its first request', async () => {
    allowManagement()
    const other = { ...site, id: 'second-site', domain: 'other.example.com', domains: ['other.example.com'] }
    vi.spyOn(sitesApi, 'list').mockResolvedValue({ items: [site, other], total: 2, page: 1, limit: 10 })
    let finish!: (value: NonNullable<SiteListItem['auto_dns']>) => void
    const sync = vi.spyOn(siteDefaultsApi, 'syncAutoDNS').mockImplementation(() => new Promise((resolve) => { finish = resolve }))
    const user = userEvent.setup()
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('other.example.com')
    await user.click(screen.getAllByRole('checkbox')[0]!)
    await user.click(screen.getByRole('button', { name: '同步解析' }))
    expect(sync).toHaveBeenCalledTimes(1)
    await act(async () => useSessionStore.getState().updatePrincipal({ permissions: ['sites.read', 'dns.read'] }))
    await act(async () => finish({ ...site.auto_dns!, state: 'pending' }))
    expect(sync).toHaveBeenCalledTimes(1)
    expect(screen.queryByText('已提交 2 个网站的同步解析')).not.toBeInTheDocument()
  })

  it('does not poll old pending tasks on entry or automatically retry a permanent write failure', async () => {
    const pending = { ...site, auto_dns: { ...site.auto_dns!, state: 'pending' as const } }
    const list = vi.spyOn(sitesApi, 'list').mockResolvedValue({ items: [pending], total: 1, page: 1, limit: 10 })
    const sync = vi.spyOn(siteDefaultsApi, 'syncAutoDNS')
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('b.example.com')
    vi.useFakeTimers()
    try {
      await act(async () => { await vi.advanceTimersByTimeAsync(65_000) })
      expect(list).toHaveBeenCalledTimes(1)
      expect(sync).not.toHaveBeenCalled()
    } finally { vi.useRealTimers() }
  })

  it('reads newly persisted public results when returning to the window without starting checks', async () => {
    const resolved = { ...site, access_readiness: publicDNS(site.domains!.map((domain) => ({ domain }))) }
    const list = vi.spyOn(sitesApi, 'list').mockResolvedValueOnce(listOf(site)).mockResolvedValue(listOf(resolved))
    const check = vi.spyOn(sitesApi, 'checkAccess')
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('b.example.com')
    expect(statusCell(domainRow('b.example.com'), '公网解析')).toHaveTextContent('解析失败')
    focusManager.setFocused(false)
    try {
      await act(async () => { focusManager.setFocused(true) })
      await waitFor(() => expect(list).toHaveBeenCalledTimes(2))
      expect(statusCell(domainRow('b.example.com'), '公网解析')).toHaveTextContent('解析正常')
      expect(check).not.toHaveBeenCalled()
    } finally { focusManager.setFocused(undefined) }
  })

  it('checks the completed manual sync once and keeps its successful persisted list result', async () => {
    allowManagement()
    let current: SiteListItem = site
    const list = vi.spyOn(sitesApi, 'list').mockImplementation(async () => listOf(current))
    vi.spyOn(siteDefaultsApi, 'syncAutoDNS').mockImplementation(async () => {
      current = { ...site, auto_dns: syncTask('pending') }
      return current.auto_dns!
    })
    const checked = publicDNS(site.domains!.map((domain) => ({ domain })))
    const check = vi.spyOn(sitesApi, 'checkAccess').mockImplementation(async () => {
      current = { ...current, access_readiness: checked }
      return checked
    })
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('b.example.com')
    vi.useFakeTimers()
    try {
      await act(async () => { fireEvent.click(within(domainRow('b.example.com')).getByRole('button', { name: '重新同步' })) })
      expect(check).not.toHaveBeenCalled()
      current = { ...current, auto_dns: syncTask('done') }
      await act(async () => { await vi.advanceTimersByTimeAsync(5100) })
      expect(check).toHaveBeenCalledExactlyOnceWith('memory-only-access-token', site.id)
      expect(statusCell(domainRow('b.example.com'), '公网解析')).toHaveTextContent('解析正常')
      expect(list.mock.results.length).toBeGreaterThanOrEqual(4)
      await act(async () => { await vi.advanceTimersByTimeAsync(10_000) })
      expect(check).toHaveBeenCalledTimes(1)
    } finally { vi.useRealTimers() }
  })

  it('never starts a check for a historical done task or a sync response without generation', async () => {
    allowManagement()
    let current: SiteListItem = { ...site, auto_dns: syncTask('done', 1) }
    vi.spyOn(sitesApi, 'list').mockImplementation(async () => listOf(current))
    const check = vi.spyOn(sitesApi, 'checkAccess')
    vi.spyOn(siteDefaultsApi, 'syncAutoDNS').mockImplementation(async () => {
      current = { ...site, auto_dns: { ...site.auto_dns!, state: 'pending' } }
      return current.auto_dns!
    })
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('b.example.com')
    expect(check).not.toHaveBeenCalled()
    current = site
    focusManager.setFocused(false)
    await act(async () => { focusManager.setFocused(true) })
    focusManager.setFocused(undefined)
    await screen.findAllByRole('button', { name: '重新同步' })
    vi.useFakeTimers()
    try {
      await act(async () => { fireEvent.click(within(domainRow('b.example.com')).getByRole('button', { name: '重新同步' })) })
      current = { ...current, auto_dns: { ...site.auto_dns!, state: 'done' } }
      await act(async () => { await vi.advanceTimersByTimeAsync(5100) })
      expect(check).not.toHaveBeenCalled()
    } finally { vi.useRealTimers() }
  })

  it('ignores an older done generation and waits for the accepted sync generation', async () => {
    allowManagement()
    let current: SiteListItem = site
    vi.spyOn(sitesApi, 'list').mockImplementation(async () => listOf(current))
    vi.spyOn(siteDefaultsApi, 'syncAutoDNS').mockImplementation(async () => {
      current = { ...site, auto_dns: syncTask('pending') }
      return current.auto_dns!
    })
    const check = vi.spyOn(sitesApi, 'checkAccess').mockResolvedValue(site.access_readiness!)
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('b.example.com')
    vi.useFakeTimers()
    try {
      await act(async () => { fireEvent.click(within(domainRow('b.example.com')).getByRole('button', { name: '重新同步' })) })
      current = { ...current, auto_dns: syncTask('done', 1) }
      await act(async () => { await vi.advanceTimersByTimeAsync(5100) })
      expect(check).not.toHaveBeenCalled()
      current = { ...current, auto_dns: syncTask('done') }
      await act(async () => { await vi.advanceTimersByTimeAsync(5100) })
      expect(check).toHaveBeenCalledTimes(1)
    } finally { vi.useRealTimers() }
  })

  it.each(['generation', 'cname', 'domains', 'provider'] as const)('discards the manual sync marker when %s changes', async (changed) => {
    allowManagement()
    let current: SiteListItem = site
    vi.spyOn(sitesApi, 'list').mockImplementation(async () => listOf(current))
    vi.spyOn(siteDefaultsApi, 'syncAutoDNS').mockImplementation(async () => {
      current = { ...site, auto_dns: syncTask('pending') }
      return current.auto_dns!
    })
    const check = vi.spyOn(sitesApi, 'checkAccess')
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('b.example.com')
    vi.useFakeTimers()
    try {
      await act(async () => { fireEvent.click(within(domainRow('b.example.com')).getByRole('button', { name: '重新同步' })) })
      current = { ...current, auto_dns: syncTask('done', changed === 'generation' ? 3 : 2),
        ...(changed === 'cname' ? { cname: 'new.cdn.example.net' } : {}),
        ...(changed === 'domains' ? { domains: ['b.example.com'] } : {}) }
      if (changed === 'provider') current = { ...current, auto_dns: { ...current.auto_dns!, provider_id: 'another-provider' } }
      await act(async () => { await vi.advanceTimersByTimeAsync(5100) })
      expect(check).not.toHaveBeenCalled()
      current = { ...site, auto_dns: syncTask('done') }
      focusManager.setFocused(false)
      await act(async () => { focusManager.setFocused(true) })
      focusManager.setFocused(undefined)
      await act(async () => { await vi.advanceTimersByTimeAsync(10) })
      expect(check).not.toHaveBeenCalled()
    } finally { vi.useRealTimers() }
  })

  it('waits for the existing site cooldown before checking a completed sync', async () => {
    allowManagement()
    let current: SiteListItem = site
    vi.spyOn(sitesApi, 'list').mockImplementation(async () => listOf(current))
    vi.spyOn(siteDefaultsApi, 'syncAutoDNS').mockImplementation(async () => {
      current = { ...site, auto_dns: syncTask('pending') }
      return current.auto_dns!
    })
    const check = vi.spyOn(sitesApi, 'checkAccess').mockResolvedValue(site.access_readiness!)
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('b.example.com')
    vi.useFakeTimers()
    try {
      await act(async () => { fireEvent.click(within(domainRow('a.example.com')).getByRole('button', { name: '立即检测' })) })
      await act(async () => { await vi.advanceTimersByTimeAsync(1000) })
      await act(async () => { fireEvent.click(within(domainRow('b.example.com')).getByRole('button', { name: '重新同步' })) })
      current = { ...current, auto_dns: syncTask('done') }
      await act(async () => { await vi.advanceTimersByTimeAsync(5100) })
      expect(check).toHaveBeenCalledTimes(1)
      await act(async () => { await vi.advanceTimersByTimeAsync(54_000) })
      expect(check).toHaveBeenCalledTimes(2)
      await act(async () => { await vi.advanceTimersByTimeAsync(10_000) })
      expect(check).toHaveBeenCalledTimes(2)
    } finally { vi.useRealTimers() }
  })

  it('expires an unfinished manual sync marker after 60 seconds', async () => {
    allowManagement()
    let current: SiteListItem = site
    vi.spyOn(sitesApi, 'list').mockImplementation(async () => listOf(current))
    vi.spyOn(siteDefaultsApi, 'syncAutoDNS').mockImplementation(async () => {
      current = { ...site, auto_dns: syncTask('pending') }
      return current.auto_dns!
    })
    const check = vi.spyOn(sitesApi, 'checkAccess')
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('b.example.com')
    vi.useFakeTimers()
    try {
      await act(async () => { fireEvent.click(within(domainRow('b.example.com')).getByRole('button', { name: '重新同步' })) })
      await act(async () => { await vi.advanceTimersByTimeAsync(65_000) })
      current = { ...current, auto_dns: syncTask('done') }
      focusManager.setFocused(false)
      await act(async () => { focusManager.setFocused(true) })
      focusManager.setFocused(undefined)
      await act(async () => { await vi.advanceTimersByTimeAsync(10) })
      expect(check).not.toHaveBeenCalled()
    } finally { vi.useRealTimers() }
  })

  it('does not repeat the completion check when the server returns 429', async () => {
    allowManagement()
    let current: SiteListItem = site
    vi.spyOn(sitesApi, 'list').mockImplementation(async () => listOf(current))
    vi.spyOn(siteDefaultsApi, 'syncAutoDNS').mockImplementation(async () => {
      current = { ...site, auto_dns: syncTask('pending') }
      return current.auto_dns!
    })
    const error = new ApiError('throttled', 429, 'access_check_throttled')
    error.retryAfter = 2
    const check = vi.spyOn(sitesApi, 'checkAccess').mockRejectedValue(error)
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('b.example.com')
    vi.useFakeTimers()
    try {
      await act(async () => { fireEvent.click(within(domainRow('b.example.com')).getByRole('button', { name: '重新同步' })) })
      current = { ...current, auto_dns: syncTask('done') }
      await act(async () => { await vi.advanceTimersByTimeAsync(5100) })
      expect(check).toHaveBeenCalledTimes(1)
      expect(screen.getByText('请在 2 秒后再次检测')).toBeInTheDocument()
      await act(async () => { await vi.advanceTimersByTimeAsync(65_000) })
      expect(check).toHaveBeenCalledTimes(1)
      expect(within(domainRow('b.example.com')).getByRole('button', { name: '立即检测' })).toBeEnabled()
    } finally { vi.useRealTimers() }
  })

  it('does not finish the previous scope manual sync after its session changes', async () => {
    allowManagement()
    let current: SiteListItem = site
    const list = vi.spyOn(sitesApi, 'list').mockImplementation(async () => listOf(current))
    vi.spyOn(siteDefaultsApi, 'syncAutoDNS').mockImplementation(async () => {
      current = { ...site, auto_dns: syncTask('pending') }
      return current.auto_dns!
    })
    const check = vi.spyOn(sitesApi, 'checkAccess')
    renderWithProviders(<SiteDnsCheckPanel onConfigureDnsApi={() => undefined} />)
    await screen.findAllByText('b.example.com')
    vi.useFakeTimers()
    try {
      await act(async () => { fireEvent.click(within(domainRow('b.example.com')).getByRole('button', { name: '重新同步' })) })
      current = { ...current, auto_dns: syncTask('done') }
      list.mockResolvedValue({ items: [], total: 0, page: 1, limit: 10 })
      const actor = principal({ scope_id: 'another-scope', permissions: ['sites.read', 'sites.manage', 'dns.read', 'dns.manage'] })
      await act(async () => { useSessionStore.getState().setSession(authResponse(actor), actor) })
      await act(async () => { await vi.advanceTimersByTimeAsync(65_000) })
      expect(check).not.toHaveBeenCalled()
    } finally { vi.useRealTimers() }
  })
})
