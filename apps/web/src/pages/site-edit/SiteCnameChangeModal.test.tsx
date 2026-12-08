import { act, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { focusManager } from '@tanstack/react-query'
import { useState } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { ApiError } from '../../api/auth'
import { siteCnameApi } from '../../api/siteCname'
import type { SiteDetail } from '../../api/sites'
import { useSessionStore } from '../../auth/session'
import i18n from '../../i18n'
import { principal } from '../../test/fixtures'
import { renderWithProviders } from '../../test/render'
import SiteCnameChangeModal from './SiteCnameChangeModal'

const detail: SiteDetail = {
  id: '66666666-6666-4666-8666-666666666666', version: 3, owner: null,
  created_at: '2026-12-06T00:00:00Z', updated_at: '2026-12-06T00:00:00Z',
  lock: { locked: false, reason: null, locked_at: null, operator: null },
  listener_state: { ipv6_desired_enabled: false, ipv6_runtime_state: 'disabled' },
  basic: { package_id: null, package_name: null, group_id: null, group_name: null, domains: ['example.com'],
    http_enabled: true, http_listen_ports: ['80'], https_listen_ports: ['443'], ipv6_enabled: false, tls_protocols: ['TLSv1.2', 'TLSv1.3'],
    origins: ['192.0.2.1'], cname: 'old.cdn.example.com', cname_state: 'done', cname_mode: 'site', cname_domain: 'cdn.example.com',
    cname_custom_label: 'old', https_enabled: false, enabled: true, status: 'active', sync_status: 'synced', is_default: false },
  origin_pool: { origins: [{ host: '192.0.2.1', port: 80, weight: 1, enabled: true }], balance_method: 'round_robin',
    failover_tries: 1, connect_timeout_ms: 3000, read_timeout_ms: 30000, failback_mode: 'auto' },
}
const options = { domains: ['cdn.example.com', 'next.example.com'], allow_custom_label: true, follows_package: false as const }

function show(overrides: Partial<Parameters<typeof SiteCnameChangeModal>[0]> = {}) {
  const onSaved = vi.fn()
  const onClose = vi.fn()
  const view = renderWithProviders(<SiteCnameChangeModal detail={detail} disabled={false} onSaved={onSaved} onClose={onClose} {...overrides} />)
  return { ...view, onSaved, onClose }
}
const confirm = () => screen.getByRole('button', { name: '确认更换' })
async function chooseDomain(user: ReturnType<typeof userEvent.setup>, domain: string) {
  await user.click(screen.getByRole('combobox', { name: '域名' }))
  await user.click(await screen.findByText(domain, { selector: '.ant-select-dropdown:not(.ant-select-dropdown-hidden) .ant-select-item-option-content' }))
}

beforeEach(async () => {
  await i18n.changeLanguage('zh-CN')
  useSessionStore.setState({ accessToken: 'token', sessionEpoch: 51, principal: principal({ permissions: ['sites.manage', 'dns.manage'] }), status: 'authenticated' })
  vi.spyOn(siteCnameApi, 'options').mockResolvedValue(options)
  vi.spyOn(siteCnameApi, 'change').mockResolvedValue({ ...detail, version: 4 })
})
afterEach(() => { focusManager.setFocused(undefined); vi.restoreAllMocks() })

describe('site CNAME replacement dialog', () => {
  it('does not save on open or mode changes, then atomically replaces with a random hostname', async () => {
    const user = userEvent.setup()
    const { onSaved, onClose } = show()
    await waitFor(() => expect(confirm()).toBeEnabled())
    expect(screen.queryByRole('textbox', { name: '域名' })).toBeNull()
    expect(screen.queryByRole('textbox', { name: '主机名' })).toBeNull()
    expect(siteCnameApi.change).not.toHaveBeenCalled()
    await user.click(confirm())
    await waitFor(() => expect(onSaved).toHaveBeenCalledOnce())
    expect(siteCnameApi.change).toHaveBeenCalledWith('token', detail.id,
      { expected_version: 3, mode: 'random', domain: 'cdn.example.com' }, expect.stringMatching(/^site-cname-/))
    expect(onClose).not.toHaveBeenCalled()
  })
  it('accepts a queued replacement while the effective CNAME still uses the old domain', async () => {
    const pending: SiteDetail = { ...detail, version: 4, basic: { ...detail.basic,
      cname_state: 'pending', cname_domain: 'next.example.com', cname_task_id: 'generation-task' } }
    vi.mocked(siteCnameApi.change).mockResolvedValue(pending)
    const user = userEvent.setup()
    const { onSaved } = show()
    await waitFor(() => expect(confirm()).toBeEnabled())
    expect(screen.getByText('当前 CNAME')).toBeInTheDocument()
    expect(screen.getByText('old.cdn.example.com')).toBeInTheDocument()
    await chooseDomain(user, 'next.example.com')
    expect(screen.getByTestId('cname-label-preview')).toHaveTextContent('新 CNAME 自动生成主机名.next.example.com')
    await user.click(confirm())
    await waitFor(() => expect(onSaved).toHaveBeenCalledWith(pending))
    expect(screen.queryByRole('alert')).toBeNull()
    expect(siteCnameApi.change).toHaveBeenCalledOnce()
  })
  it('lets an authorized tenant choose a permitted domain and specify a hostname in one request', async () => {
    const user = userEvent.setup()
    const { onSaved } = show()
    await waitFor(() => expect(confirm()).toBeEnabled())
    await user.click(screen.getByRole('radio', { name: '指定更换' }))
    const hostname = screen.getByRole('textbox', { name: '主机名' })
    await user.clear(hostname)
    await user.type(hostname, 'Shop')
    await chooseDomain(user, 'next.example.com')
    expect(screen.getByTestId('cname-label-preview')).toHaveTextContent('shop.next.example.com')
    expect(siteCnameApi.change).not.toHaveBeenCalled()
    await user.click(confirm())
    await waitFor(() => expect(onSaved).toHaveBeenCalledOnce())
    expect(siteCnameApi.change).toHaveBeenCalledWith('token', detail.id,
      { expected_version: 3, mode: 'specified', domain: 'next.example.com', label: 'shop' }, expect.any(String))
  })
  it('keeps the existing domain out of the choices when the server no longer allows it', async () => {
    vi.mocked(siteCnameApi.options).mockResolvedValue({ ...options, domains: ['first.example.com', 'second.example.com'] })
    const user = userEvent.setup()
    show()
    await screen.findByRole('combobox', { name: '域名' })
    await waitFor(() => expect(screen.queryByText('正在读取可用域名')).toBeNull())
    expect(confirm()).toBeDisabled()
    await user.click(screen.getByRole('combobox', { name: '域名' }))
    expect(screen.queryByRole('option', { name: 'cdn.example.com' })).toBeNull()
    expect(screen.getAllByRole('option').map((item) => item.textContent)).toEqual(['first.example.com', 'second.example.com'])
  })
  it('disables replacement when the server does not grant edit permission', async () => {
    vi.mocked(siteCnameApi.options).mockResolvedValue({ ...options, allow_custom_label: false })
    show()
    await waitFor(() => expect(screen.queryByText('正在读取可用域名')).toBeNull())
    expect(confirm()).toBeDisabled()
    expect(screen.getByRole('radio', { name: '指定更换' })).toBeDisabled()
    expect(siteCnameApi.change).not.toHaveBeenCalled()
  })
  it.each(['', '-shop', 'shop.', 'a_b'])('refuses an invalid specified hostname %j', async (label) => {
    const user = userEvent.setup()
    show()
    await waitFor(() => expect(confirm()).toBeEnabled())
    await user.click(screen.getByRole('radio', { name: '指定更换' }))
    const input = screen.getByRole('textbox', { name: '主机名' })
    await user.clear(input)
    if (label) await user.type(input, label)
    expect(confirm()).toBeDisabled()
    expect(siteCnameApi.change).not.toHaveBeenCalled()
  })
  it('retains and retries the exact request after an unknown result, even if detail revision advances', async () => {
    vi.mocked(siteCnameApi.change).mockRejectedValueOnce(new ApiError('private transport', 0, 'network_error'))
    const user = userEvent.setup()
    const onSaved = vi.fn()
    let update!: (value: number) => void
    function Site() {
      const [version, setVersion] = useState(3)
      update = setVersion
      return <SiteCnameChangeModal detail={{ ...detail, version }} disabled={false} onSaved={onSaved} onClose={() => {}} />
    }
    renderWithProviders(<Site />)
    await waitFor(() => expect(confirm()).toBeEnabled())
    await user.click(confirm())
    expect(await screen.findByText('暂未收到更换结果，可以关闭弹窗后重试')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: '关闭' })).toBeEnabled()
    expect(screen.getByRole('combobox', { name: '域名' })).toBeDisabled()
    expect(screen.getByRole('radio', { name: '指定更换' })).toBeDisabled()
    expect(screen.queryByText('private transport')).toBeNull()
    act(() => update(5))
    await user.click(screen.getByRole('button', { name: '重试' }))
    await waitFor(() => expect(onSaved).toHaveBeenCalledOnce())
    const calls = vi.mocked(siteCnameApi.change).mock.calls
    expect(calls).toHaveLength(2)
    expect(calls[1]).toEqual(calls[0])
  })
  it('allows correction after a definite refusal and creates a fresh idempotency key', async () => {
    vi.mocked(siteCnameApi.change).mockRejectedValueOnce(new ApiError('private refusal', 409, 'cname_label_taken'))
    const user = userEvent.setup()
    const { onSaved } = show()
    await waitFor(() => expect(confirm()).toBeEnabled())
    await user.click(confirm())
    expect(await screen.findByText('此主机名已被使用，请使用其他主机名')).toBeInTheDocument()
    await waitFor(() => expect(confirm()).toBeEnabled())
    await chooseDomain(user, 'next.example.com')
    await user.click(confirm())
    await waitFor(() => expect(onSaved).toHaveBeenCalledOnce())
    const calls = vi.mocked(siteCnameApi.change).mock.calls
    expect(calls[1][2].domain).toBe('next.example.com')
    expect(calls[1][3]).not.toBe(calls[0][3])
  })
  it('shows a definite busy response without trapping the user in unknown-result retry', async () => {
    vi.mocked(siteCnameApi.change).mockRejectedValueOnce(new ApiError('private', 409, 'site_dns_mutation_in_progress'))
    const user = userEvent.setup()
    const { onClose } = show()
    await waitFor(() => expect(confirm()).toBeEnabled())
    await user.click(confirm())
    expect(await screen.findByText('CNAME 生成任务正在处理，请稍后重试')).toBeInTheDocument()
    expect(screen.getByRole('combobox', { name: '域名' })).toBeEnabled()
    expect(screen.queryByRole('button', { name: '重试' })).toBeNull()
    await user.click(screen.getByRole('button', { name: '关闭弹窗' }))
    expect(onClose).toHaveBeenCalledOnce()
  })
  it('blocks a domain removed by a fresh options read', async () => {
    const user = userEvent.setup()
    show()
    await waitFor(() => expect(confirm()).toBeEnabled())
    await chooseDomain(user, 'next.example.com')
    vi.mocked(siteCnameApi.options).mockResolvedValue({ ...options, domains: ['cdn.example.com'] })
    act(() => { focusManager.setFocused(false); focusManager.setFocused(true) })
    expect(await screen.findByText('所选域名已不可用，请重新选择')).toBeInTheDocument()
    expect(confirm()).toBeDisabled()
    expect(siteCnameApi.change).not.toHaveBeenCalled()
  })
  it('handles loading, failure with retry, empty options and read permission denial', async () => {
    vi.mocked(siteCnameApi.options).mockRejectedValueOnce(new ApiError('private', 503, 'unavailable'))
      .mockResolvedValueOnce({ ...options, domains: [] })
    const user = userEvent.setup()
    show()
    expect(await screen.findByText('可用域名读取失败，请重试')).toBeInTheDocument()
    expect(confirm()).toBeDisabled()
    await user.click(screen.getByRole('button', { name: '重试' }))
    expect(await screen.findByText('暂无可用 CNAME 域名，请联系管理员配置')).toBeInTheDocument()
    expect(confirm()).toBeDisabled()
    vi.mocked(siteCnameApi.options).mockRejectedValueOnce(new ApiError('private', 403, 'permission_denied'))
    act(() => { focusManager.setFocused(false); focusManager.setFocused(true) })
    expect(await screen.findByText('没有更改此网站 CNAME 的权限')).toBeInTheDocument()
    expect(screen.queryByText('private')).toBeNull()
  })
  it('does not fetch or submit when editing is disabled', () => {
    show({ disabled: true })
    expect(screen.getByText('没有更改此网站 CNAME 的权限')).toBeInTheDocument()
    expect(confirm()).toBeDisabled()
    expect(siteCnameApi.options).not.toHaveBeenCalled()
    expect(siteCnameApi.change).not.toHaveBeenCalled()
  })
  it('ignores a late mutation result after leaving the site', async () => {
    let done!: (value: SiteDetail) => void
    vi.mocked(siteCnameApi.change).mockReturnValue(new Promise((resolve) => { done = resolve }))
    const user = userEvent.setup()
    const view = show()
    await waitFor(() => expect(confirm()).toBeEnabled())
    await user.click(confirm())
    view.unmount()
    await act(async () => done({ ...detail, version: 4 }))
    expect(view.onSaved).not.toHaveBeenCalled()
  })
  it('shows a loading state and sends only one replacement while confirmation is pending', async () => {
    let loaded!: (value: typeof options) => void
    vi.mocked(siteCnameApi.options).mockReturnValueOnce(new Promise((resolve) => { loaded = resolve }))
    let done!: (value: SiteDetail) => void
    vi.mocked(siteCnameApi.change).mockReturnValue(new Promise((resolve) => { done = resolve }))
    const user = userEvent.setup()
    const { onSaved } = show()
    expect(screen.getByRole('status')).toHaveTextContent('正在读取可用域名')
    expect(confirm()).toBeDisabled()
    await act(async () => loaded(options))
    await waitFor(() => expect(confirm()).toBeEnabled())
    await user.dblClick(confirm())
    expect(siteCnameApi.change).toHaveBeenCalledOnce()
    expect(screen.getByRole('button', { name: '取消' })).toBeEnabled()
    await act(async () => done({ ...detail, version: 4 }))
    await waitFor(() => expect(onSaved).toHaveBeenCalledOnce())
  })
  it('does not deliver a previous session’s late success to the new session', async () => {
    let done!: (value: SiteDetail) => void
    vi.mocked(siteCnameApi.change).mockReturnValue(new Promise((resolve) => { done = resolve }))
    const user = userEvent.setup()
    const view = show()
    await waitFor(() => expect(confirm()).toBeEnabled())
    await user.click(confirm())
    act(() => useSessionStore.setState({ sessionEpoch: 52, principal: principal({ user_id: 'another-user' }) }))
    await act(async () => done({ ...detail, version: 4 }))
    expect(view.onSaved).not.toHaveBeenCalled()
  })
})
