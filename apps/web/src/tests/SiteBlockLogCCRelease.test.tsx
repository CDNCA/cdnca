import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { analyticsLogsApi, type CCBan } from '../api/analyticsLogs'
import { ApiError } from '../api/auth'
import { securityBansApi, type SecurityBan } from '../api/securityBans'
import { useSessionStore } from '../auth/session'
import SiteBlockLogPage from '../pages/SiteBlockLogPage'
import { authResponse, principal } from '../test/fixtures'
import { renderWithProviders } from '../test/render'
import { changeLocale } from '../i18n'

const siteID = '018f0000-0000-7000-8000-000000000020'
const record: CCBan = {
  site_id: siteID, host: '192.0.2.40', site_domain: 'www.example.test', client_ip: '192.0.2.9',
  rule_id: '018f1000-0000-7000-8000-000000000026', rule_name: '登录限频', ban_count: 3,
  first_banned_at: '2026-11-29T07:00:00Z', last_banned_at: '2026-11-29T08:00:00Z',
}
const active: SecurityBan = {
  id: '018f0000-0000-7000-8000-000000000050', tenant_scope_id: '018f0000-0000-7000-8000-000000000011',
  site_id: siteID, site_domain: 'www.example.test', client_ip: '192.0.2.9', source: 'cc', rule_id: record.rule_id,
  reason: '', banned_at: record.last_banned_at, banned_until: '2026-11-29T09:00:00Z', created_by: null,
  released_at: null, released_by: null, state: 'active', market: null, delivery: null,
}
const page = (items: SecurityBan[]) => ({ items, total: items.length, page: 1, limit: 20 })

async function openCC(permissions = ['sites.read', 'security_policies.read', 'security_policies.manage']) {
  const actor = principal({ permissions })
  useSessionStore.getState().setSession(authResponse(actor), actor)
  vi.spyOn(analyticsLogsApi, 'listCurrentBlocks').mockResolvedValue({ data: [], total_count: 0, snapshot_at: record.last_banned_at })
  vi.spyOn(analyticsLogsApi, 'listCCBans').mockResolvedValue({ data: [record], truncated: false })
  const user = userEvent.setup()
  renderWithProviders(<SiteBlockLogPage />)
  await user.click(await screen.findByRole('tab', { name: 'CC 自动封禁' }))
  await screen.findByText(record.site_domain!)
  return user
}

describe('CC automatic ban display and release', () => {
  it('names the site and rule without exposing request-host IPs or a bare rule UUID', async () => {
    const lookup = vi.spyOn(securityBansApi, 'list')
    await openCC(['sites.read'])
    expect(screen.getByText('登录限频')).toBeInTheDocument()
    expect(screen.queryByText(record.host)).not.toBeInTheDocument()
    expect(screen.queryByText(record.rule_id)).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: '解除封禁' })).not.toBeInTheDocument()
    expect(lookup).not.toHaveBeenCalled()
  })

  it('checks the exact current site/IP ban and releases its entry through the audited API', async () => {
    const lookup = vi.spyOn(securityBansApi, 'list').mockResolvedValue(page([active]))
    const release = vi.spyOn(securityBansApi, 'release').mockResolvedValue({ ...active, state: 'released', released_at: '2026-11-29T08:05:00Z' })
    const user = await openCC()
    await user.click(screen.getByRole('button', { name: '解除封禁' }))
    const dialog = await screen.findByRole('dialog')
    await waitFor(() => expect(within(dialog).getByRole('button', { name: '确认解除' })).toBeEnabled())
    expect(lookup).toHaveBeenCalledWith(expect.any(String), 'tenant', {
      page: 1, limit: 20, site_id: siteID, client_ip: record.client_ip, source: 'cc', state: 'active',
    })
    expect(release).not.toHaveBeenCalled()
    await user.click(within(dialog).getByRole('button', { name: '确认解除' }))
    await waitFor(() => expect(release).toHaveBeenCalledWith(expect.any(String), 'tenant', active.id))
    expect(await screen.findByText('已提交解除封禁，正在下发到节点')).toBeInTheDocument()
    expect(screen.getByText('登录限频')).toBeInTheDocument()
    expect(screen.getByText('3')).toBeInTheDocument()
  })

  it('includes active CC bans in the current list and releases them from that row', async () => {
    const actor = principal({ permissions: ['sites.read', 'security_policies.manage'] })
    useSessionStore.getState().setSession(authResponse(actor), actor)
    const currentRow = {
      id: active.id, tenant_id: active.tenant_scope_id, site_id: siteID, site_display_id: 42,
      domain: record.site_domain!, position: 'CN-Beijing', cidr: `${record.client_ip}/32`,
      reason_code: 'cc_temporary_ban' as const, blocked_at: active.banned_at, unlockable: true,
      source: 'cc' as const, rule_id: record.rule_id,
    }
    const current = vi.spyOn(analyticsLogsApi, 'listCurrentBlocks')
      .mockResolvedValueOnce({ data: [currentRow], total_count: 1, snapshot_at: active.banned_at })
      .mockResolvedValue({ data: [], total_count: 0, snapshot_at: active.banned_at })
    const lookup = vi.spyOn(securityBansApi, 'list').mockResolvedValue(page([active]))
    const release = vi.spyOn(securityBansApi, 'release').mockResolvedValue({
      ...active, state: 'released', released_at: '2026-11-29T08:05:00Z',
    })
    const user = userEvent.setup()
    renderWithProviders(<SiteBlockLogPage />)

    expect(await screen.findByRole('tab', { name: '当前拉黑', selected: true })).toBeInTheDocument()
    const row = (await screen.findByText(record.site_domain!)).closest('tr')!
    expect(within(row).getByText('CC 自动封禁')).toBeInTheDocument()
    expect(within(row).getByText(`${record.client_ip}/32`)).toBeInTheDocument()
    await user.click(within(row).getByRole('button', { name: '解除封禁' }))
    const dialog = await screen.findByRole('dialog')
    await waitFor(() => expect(within(dialog).getByRole('button', { name: '确认解除' })).toBeEnabled())
    expect(lookup).toHaveBeenCalledWith(expect.any(String), 'tenant', {
      page: 1, limit: 20, site_id: siteID, client_ip: record.client_ip, source: 'cc', state: 'active',
    })
    await user.click(within(dialog).getByRole('button', { name: '确认解除' }))
    await waitFor(() => expect(release).toHaveBeenCalledWith(expect.any(String), 'tenant', active.id))
    expect(await screen.findByText('已提交解除封禁，正在下发到节点')).toBeInTheDocument()
    await waitFor(() => expect(current).toHaveBeenCalledTimes(2))
  })

  it('retains expired historical rows and disables release when there is no active ban', async () => {
    vi.spyOn(securityBansApi, 'list').mockResolvedValue(page([]))
    const release = vi.spyOn(securityBansApi, 'release')
    const user = await openCC()
    await user.click(screen.getByRole('button', { name: '解除封禁' }))
    const dialog = await screen.findByRole('dialog')
    expect(await within(dialog).findByText('当前没有该网站对该 IP 的有效封禁，历史记录仍会保留')).toBeInTheDocument()
    expect(within(dialog).getByRole('button', { name: '确认解除' })).toBeDisabled()
    expect(release).not.toHaveBeenCalled()
  })

  it('does not release a ban from a mismatched site or IP', async () => {
    vi.spyOn(securityBansApi, 'list').mockResolvedValue(page([{ ...active, client_ip: '192.0.2.10' }]))
    const release = vi.spyOn(securityBansApi, 'release')
    const user = await openCC()
    await user.click(screen.getByRole('button', { name: '解除封禁' }))
    const dialog = await screen.findByRole('dialog')
    await within(dialog).findByRole('button', { name: '重试' })
    expect(within(dialog).getByRole('button', { name: '确认解除' })).toBeDisabled()
    expect(release).not.toHaveBeenCalled()
  })

  it('keeps confirmation disabled on permission refusal and allows a read retry', async () => {
    const lookup = vi.spyOn(securityBansApi, 'list').mockRejectedValueOnce(new ApiError('denied', 403, 'permission_denied')).mockResolvedValue(page([active]))
    const user = await openCC()
    await user.click(screen.getByRole('button', { name: '解除封禁' }))
    const dialog = await screen.findByRole('dialog')
    const retry = await within(dialog).findByRole('button', { name: '重试' })
    expect(within(dialog).getByRole('button', { name: '确认解除' })).toBeDisabled()
    await user.click(retry)
    await waitFor(() => expect(within(dialog).getByRole('button', { name: '确认解除' })).toBeEnabled())
    expect(lookup).toHaveBeenCalledTimes(2)
  })

  it('rereads state on a concurrent expiry and cannot submit the stale ban again', async () => {
    const lookup = vi.spyOn(securityBansApi, 'list').mockResolvedValueOnce(page([active])).mockResolvedValue(page([]))
    const release = vi.spyOn(securityBansApi, 'release').mockRejectedValue(new ApiError('expired', 409, 'security_ban_not_active'))
    const user = await openCC()
    await user.click(screen.getByRole('button', { name: '解除封禁' }))
    const dialog = await screen.findByRole('dialog')
    await waitFor(() => expect(within(dialog).getByRole('button', { name: '确认解除' })).toBeEnabled())
    await user.click(within(dialog).getByRole('button', { name: '确认解除' }))
    await waitFor(() => expect(lookup).toHaveBeenCalledTimes(2))
    expect(within(dialog).getByRole('button', { name: '确认解除' })).toBeDisabled()
    expect(release).toHaveBeenCalledTimes(1)
    expect(screen.getByText('登录限频')).toBeInTheDocument()
  })

  it('recovers an unconfirmed write by reading current state before allowing another attempt', async () => {
    const lookup = vi.spyOn(securityBansApi, 'list').mockResolvedValueOnce(page([active])).mockResolvedValue(page([]))
    const release = vi.spyOn(securityBansApi, 'release').mockRejectedValue(new ApiError('timeout', 504, 'gateway_timeout'))
    const user = await openCC()
    await user.click(screen.getByRole('button', { name: '解除封禁' }))
    const dialog = await screen.findByRole('dialog')
    await waitFor(() => expect(within(dialog).getByRole('button', { name: '确认解除' })).toBeEnabled())
    await user.click(within(dialog).getByRole('button', { name: '确认解除' }))
    expect(await within(dialog).findByText('操作结果未确认，已重新查询当前封禁状态')).toBeInTheDocument()
    await waitFor(() => expect(lookup).toHaveBeenCalledTimes(2))
    expect(within(dialog).getByRole('button', { name: '确认解除' })).toBeDisabled()
    expect(release).toHaveBeenCalledTimes(1)
    expect(screen.getByText('登录限频')).toBeInTheDocument()
  })

  it('provides all release states in the pseudo locale', async () => {
    vi.spyOn(securityBansApi, 'list').mockResolvedValue(page([active]))
    const user = await openCC()
    await changeLocale('qps-ploc')
    await user.click(screen.getByRole('button', { name: '[!! Rêlêåsê ßåñ !!]' }))
    const dialog = await screen.findByRole('dialog')
    await waitFor(() => expect(within(dialog).getByRole('button', { name: '[!! Çöñfïrm rêlêåsê !!]' })).toBeEnabled())
    expect(within(dialog).getByText(/www\.example\.test · 192\.0\.2\.9/)).toBeInTheDocument()
    expect(dialog.textContent).not.toMatch(/blockState\.|source\.|actions\./)
  })
})
