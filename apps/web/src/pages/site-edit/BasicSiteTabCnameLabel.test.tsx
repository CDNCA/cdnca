import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { App } from 'antd'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type { SiteBasicConfig, SiteDetail, SiteOriginPool } from '../../api/sites'
import { siteCnameApi } from '../../api/siteCname'
import { ApiError } from '../../api/auth'
import { useSessionStore } from '../../auth/session'
import i18n from '../../i18n'
import { renderWithProviders } from '../../test/render'
import BasicSiteTab from './BasicSiteTab'

const basic: SiteBasicConfig = {
  package_id: null, package_name: null, group_id: null, group_name: null, domains: ['example.com'], http_enabled: true,
  http_listen_ports: ['80'], https_listen_ports: ['443'], ipv6_enabled: false, tls_protocols: ['TLSv1.2', 'TLSv1.3'],
  origins: ['192.0.2.1'], cname: 'n0kkk8g1.cdn86.com', cname_state: 'done', cname_mode: 'site', cname_domain: 'cdn86.com',
  https_enabled: false, enabled: true, status: 'active', sync_status: 'synced', is_default: false,
}
const pool: SiteOriginPool = {
  origins: [{ host: '192.0.2.1', port: 80, weight: 1, enabled: true, level: 0 }],
  balance_method: 'round_robin', failover_tries: 1, connect_timeout_ms: 3000, read_timeout_ms: 30000, failback_mode: 'auto',
}
const detail: SiteDetail = {
  id: '66666666-6666-4666-8666-666666666666', version: 3, owner: null, created_at: '2026-10-27T00:00:00Z',
  updated_at: '2026-10-27T00:00:00Z', lock: { locked: false, reason: null, locked_at: null, operator: null },
  listener_state: { ipv6_desired_enabled: false, ipv6_runtime_state: 'disabled' }, basic, origin_pool: pool,
}

function renderTab(role: 'admin' | 'user', value: SiteBasicConfig) {
  return renderWithProviders(<App><BasicSiteTab role={role} canManageDNS errors={{}} originPool={pool} value={value} detail={detail}
    onChange={() => {}} onBlockedAction={() => {}} onOriginChange={() => {}} /></App>)
}

beforeEach(async () => {
  await i18n.changeLanguage('zh-CN')
  useSessionStore.setState({ accessToken: 'access-token', sessionEpoch: 1, status: 'authenticated' } as never)
  vi.spyOn(siteCnameApi, 'options').mockResolvedValue({ domains: ['cdn86.com', 'next.example.com'], allow_custom_label: true, follows_package: false })
})
afterEach(() => { vi.restoreAllMocks() })

// CNAME 更换按站点权限读取域名候选并独立提交。
describe('BasicSiteTab CNAME hostname', () => {
  it.each(['footer', 'close', 'escape'])('can close an unknown replacement with %s and reopen to retry the same request', async (method) => {
    vi.spyOn(siteCnameApi, 'change').mockRejectedValue(new ApiError('private', 500, 'internal_error'))
    const user = userEvent.setup({ delay: null })
    renderTab('admin', basic)
    await user.click(screen.getByRole('button', { name: '更改CNAME' }))
    await user.click(await screen.findByRole('button', { name: '确认更换' }))
    const retry = await screen.findByRole('button', { name: '重试' })
    expect(retry).toBeEnabled()
    if (method === 'escape') fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape', code: 'Escape', keyCode: 27 })
    else await user.click(screen.getByRole('button', { name: method === 'footer' ? '关闭' : '关闭弹窗' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(siteCnameApi.change).toHaveBeenCalledOnce()
    await user.click(screen.getByRole('button', { name: '更改CNAME' }))
    expect(await screen.findByRole('button', { name: '重试' })).toBeEnabled()
    expect(screen.getByRole('combobox', { name: '域名' })).toBeDisabled()
    await user.click(screen.getByRole('button', { name: '重试' }))
    await waitFor(() => expect(siteCnameApi.change).toHaveBeenCalledTimes(2))
    const calls = vi.mocked(siteCnameApi.change).mock.calls
    expect(calls[1]).toEqual(calls[0])
  })
  it('lets an administrator fill the hostname of a site-mode CNAME and previews it', async () => {
    const user = userEvent.setup({ delay: null })
    renderTab('admin', basic)
    await user.click(screen.getByRole('button', { name: '更改CNAME' }))
    await waitFor(() => expect(screen.getByRole('radio', { name: '指定更换' })).toBeEnabled())
    await user.click(screen.getByRole('radio', { name: '指定更换' }))
    const input = await screen.findByRole('textbox', { name: '主机名' })
    await waitFor(() => expect(input).toBeEnabled())
    await user.type(input, 'shop')
    expect(screen.getByTestId('cname-label-preview')).toHaveTextContent('shop.cdn86.com')
  })

  it('offers random or specified replacement with a server-provided domain selector', async () => {
    const user = userEvent.setup({ delay: null })
    renderTab('admin', basic)
    await user.click(screen.getByRole('button', { name: '更改CNAME' }))
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByRole('radio', { name: '随机更换' })).toBeChecked()
    expect(within(dialog).getByRole('radio', { name: '指定更换' })).toBeInTheDocument()
    expect(within(dialog).queryByRole('textbox', { name: '域名' })).toBeNull()
    expect(within(dialog).getByRole('combobox', { name: '域名' })).toBeInTheDocument()
  })

  it('offers an authorized user a change entry and a copy button', () => {
    renderTab('user', basic)
    expect(screen.getAllByText('n0kkk8g1.cdn86.com').length).toBeGreaterThan(0)
    expect(screen.getByRole('button', { name: '复制CNAME' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: '更改CNAME' })).toBeEnabled()
  })
})
