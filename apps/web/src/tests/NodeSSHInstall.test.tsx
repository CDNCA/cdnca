import { act, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'

import { ApiError } from '../api/auth'
import { parseHosts, type SSHInstallJob } from '../api/nodeSSHInstall'
import { changeLocale } from '../i18n'
import NodeSSHInstall from '../pages/NodeSSHInstall'
import { renderWithProviders } from '../test/render'

const fingerprint = `SHA256:${'A'.repeat(43)}`

function job(overrides: Partial<SSHInstallJob>): SSHInstallJob {
  return {
    id: '11111111-1111-4111-8111-111111111111', batch_id: '22222222-2222-4222-8222-222222222222',
    host: '203.0.113.7', port: 22, username: 'root', auth_kind: 'password', node_name: '',
    host_key_sha256: fingerprint, host_key_confirmed: false, state: 'awaiting_host_key', failure_code: '',
    progress: [], node_id: null, attempts: 0, created_at: '2026-10-18T00:00:00Z', started_at: null, finished_at: null,
    ...overrides,
  }
}

function reply(value: unknown, status = 200): Promise<Response> {
  return Promise.resolve(new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json' } }))
}

describe('NodeSSHInstall', () => {
  it('parses pasted host lists', () => {
    expect(parseHosts(' 203.0.113.7\n203.0.113.8, 203.0.113.7  edge.example.net，198.51.100.1 ')).toEqual([
      '203.0.113.7', '203.0.113.8', 'edge.example.net', '198.51.100.1'])
    expect(parseHosts(Array.from({ length: 150 }, (_, index) => `198.51.100.${index}`).join('\n'))).toHaveLength(101)
  })

  it('creates a batch, shows the host key and confirms it; the password is not kept', async () => {
    const calls: Array<{ url: string; init?: RequestInit }> = []
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      calls.push({ url: String(input), init })
      if (String(input).endsWith('/confirm-host-key')) return reply(job({ state: 'pending', host_key_confirmed: true }))
      if (init?.method === 'POST') return reply({ items: [job({}), job({ id: '33333333-3333-4333-8333-333333333333', host: '203.0.113.8' })] }, 201)
      return reply({ items: [job({ state: 'running', progress: ['[cdnca-edge] preflight passed'] })] })
    })
    const user = userEvent.setup()
    renderWithProviders(<NodeSSHInstall getAccessToken={() => 'token'} errorText={(error: ApiError) => error.code} />)
    await user.type(screen.getByLabelText('服务器 IP 或域名'), '203.0.113.7\n203.0.113.8')
    await user.type(screen.getByLabelText('SSH 密码'), 'root-secret')
    await user.click(screen.getByRole('button', { name: '开始' }))
    expect(await screen.findAllByText(fingerprint)).toHaveLength(2)
    const post = calls.find((call) => call.init?.method === 'POST')!
    const created = JSON.parse(String(post.init?.body))
    expect(post.url).toBe('/v1/admin/nodes/ssh-installs')
    expect(created).toEqual({ hosts: ['203.0.113.7', '203.0.113.8'], port: 22, username: 'root', password: 'root-secret', restrict_ssh: false,
      language: 'zh-CN' })
    expect(screen.getByLabelText('SSH 密码')).toHaveValue('')
    await user.click(screen.getAllByRole('button', { name: '确认指纹并安装' })[0])
    await waitFor(() => expect(screen.getByText('排队中')).toBeInTheDocument())
    const confirm = calls.find((call) => call.url.endsWith('/confirm-host-key'))
    expect(JSON.parse(String(confirm?.init?.body))).toEqual({ host_key_sha256: fingerprint })
  })

  // The "add node -> SSH remote install" dialog: 409 controller_egress_unknown says what to fill in.
  it('explains a controller egress refusal instead of a generic request failure', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((_input, init) =>
      init?.method === 'POST' ? reply({ error: { code: 'controller_egress_unknown' } }, 409) : reply({ items: [] }))
    const user = userEvent.setup()
    renderWithProviders(<NodeSSHInstall getAccessToken={() => 'token'} errorText={() => '请求失败，请稍后重试'} />)
    await user.type(screen.getByLabelText('服务器 IP 或域名'), '203.0.113.7')
    await user.type(screen.getByLabelText('SSH 密码'), 'root-secret')
    await user.click(screen.getByLabelText('限制节点 SSH 访问来源'))
    expect(screen.getByLabelText('额外允许的地址（可选）')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: '开始' }))
    expect(await screen.findByText(/无法开启 SSH 访问限制。请在「额外允许的地址」里填主控出口 IP/)).toBeInTheDocument()
    expect(screen.queryByText('请求失败，请稍后重试')).toBeNull()
  })

  it('shows a readable failure', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(() =>
      reply({ items: [job({ state: 'failed', failure_code: 'ssh_auth_failed', host_key_sha256: fingerprint })] }, 201))
    const user = userEvent.setup()
    renderWithProviders(<NodeSSHInstall getAccessToken={() => 'token'} errorText={(error: ApiError) => error.code} />)
    await user.type(screen.getByLabelText('服务器 IP 或域名'), '203.0.113.7')
    await user.type(screen.getByLabelText('SSH 密码'), 'x')
    await user.click(screen.getByRole('button', { name: '开始' }))
    expect(await screen.findByText('SSH 登录失败（用户名、密码或私钥错误）')).toBeInTheDocument()
  })

  it('shows an installed node waiting for its first ticket as installed, not failed', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(() =>
      reply({ items: [job({ state: 'succeeded', failure_code: 'installed_pending_ticket', host_key_confirmed: true })] }, 201))
    const user = userEvent.setup()
    renderWithProviders(<NodeSSHInstall getAccessToken={() => 'token'} errorText={(error: ApiError) => error.code} />)
    await user.type(screen.getByLabelText('服务器 IP 或域名'), '203.0.113.7')
    await user.type(screen.getByLabelText('SSH 密码'), 'x')
    await user.click(screen.getByRole('button', { name: '开始' }))
    expect(await screen.findByText('已安装、待首票')).toBeInTheDocument()
    // INSTALL-P2-02：已初始化但凭据未生效时先指向凭据列与授权连接，不再无条件要求去初始化。
    expect(screen.getByText(/已安装、等待授权凭据生效：请在节点上查看 journalctl -u cdnca-edge-agent/)).toBeInTheDocument()
    expect(screen.queryByText('失败')).not.toBeInTheDocument()
    expect(screen.queryByText('已完成')).not.toBeInTheDocument()
  })

  it.each([
    ['installed_pending_initialization', '已安装、待初始化', /请到「节点列表 → 待初始化」初始化该节点/],
    ['installed_banned', '已安装、已被封禁', /本主控安装已被授权方停用/],
    ['installed_ticket_expired', '已安装、凭据已过期', /授权签名凭据已过期/],
    ['installed_resume_failed', '已安装、恢复服务失败', /凭据已生效，但节点恢复对外服务失败/],
  ])('shows %s as its own installed state with the cause, not failed', async (code, label, cause) => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(() =>
      reply({ items: [job({ state: 'succeeded', failure_code: code, host_key_confirmed: true })] }, 201))
    const user = userEvent.setup()
    renderWithProviders(<NodeSSHInstall getAccessToken={() => 'token'} errorText={(error: ApiError) => error.code} />)
    await user.type(screen.getByLabelText('服务器 IP 或域名'), '203.0.113.7')
    await user.type(screen.getByLabelText('SSH 密码'), 'x')
    await user.click(screen.getByRole('button', { name: '开始' }))
    expect(await screen.findByText(label)).toBeInTheDocument()
    expect(screen.getByText(cause)).toBeInTheDocument()
    expect(screen.queryByText('失败')).not.toBeInTheDocument()
    expect(screen.queryByText('已完成')).not.toBeInTheDocument()
    expect(screen.queryByText(/安装脚本执行失败/)).not.toBeInTheDocument()
  })

  it('brings back jobs started before the dialog was closed (NET-08)', async () => {
    const calls: string[] = []
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      calls.push(`${init?.method ?? 'GET'} ${String(input)}`)
      return reply({ items: [job({ state: 'running', progress: ['[cdnca-edge] downloading'] })] })
    })
    renderWithProviders(<NodeSSHInstall getAccessToken={() => 'token'} errorText={(error: ApiError) => error.code} />)
    expect(await screen.findByText('安装中')).toBeInTheDocument()
    expect(screen.getByText('正在下载节点安装包')).toBeInTheDocument()
    expect(screen.getByText(/^最近安装任务 · 更新于 /)).toBeInTheDocument()
    expect(calls[0]).toBe('GET /v1/admin/nodes/ssh-installs')
  })

  it.each([
    ['zh-CN', /主控出口地址和额外允许的地址/, /5 分钟内未收到主控确认/, /只放行此处填写的地址/],
    ['zh-TW', /主控出口地址和額外允許的地址/, /5 分鐘內未收到主控確認/, /只放行此處填寫的地址/],
    ['en-US', /controller’s egress addresses and any additional addresses/, /within 5 minutes/, /only the addresses you enter here/],
  ] as const)('explains allowed SSH sources and conditional rollback in %s', async (language, sources, rollback, fallback) => {
    await changeLocale(language)
    const user = userEvent.setup()
    renderWithProviders(<NodeSSHInstall single getAccessToken={() => null} errorText={(error) => error.code} />)
    expect(document.body).not.toHaveTextContent(/与左侧相同|與左側相同|other tab|不会锁死|不會鎖死|cannot lock you out/)
    expect(screen.getByText(sources)).toHaveTextContent(rollback)
    await user.click(screen.getByRole('checkbox'))
    expect(screen.getByText(fallback)).toBeInTheDocument()
  })

  it.each([
    ['zh-CN', '最近安装任务 · 更新于 ', 'zh-CN'],
    ['zh-TW', '最近安裝任務 · 更新於 ', 'zh-TW'],
    ['en-US', 'Recent installs · Updated at ', 'en-US'],
    ['qps-ploc', '最近安装任务 · 更新于 ', 'zh-CN'],
  ] as const)('formats the last successful refresh in %s', async (language, label, timeLocale) => {
    await changeLocale(language)
    const now = new Date(2026, 9, 18, 16, 5, 4)
    vi.useFakeTimers({ toFake: ['Date'], now })
    try {
      vi.spyOn(globalThis, 'fetch').mockImplementation(() => reply({ items: [job({ state: 'succeeded' })] }))
      renderWithProviders(<NodeSSHInstall getAccessToken={() => 'token'} errorText={(error) => error.code} />)
      await screen.findByText(`${label}${now.toLocaleTimeString(timeLocale)}`, { exact: false })
    } finally {
      vi.useRealTimers()
    }
  })

  it('says a status read failed and keeps the last rows; a 403 drops them', async () => {
    let status = 200
    vi.spyOn(globalThis, 'fetch').mockImplementation(() => status === 200
      ? reply({ items: [job({ state: 'running' })] })
      : reply({ error: { code: status === 403 ? 'forbidden' : 'internal_error', message: 'x' } }, status))
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] })
    try {
      renderWithProviders(<NodeSSHInstall getAccessToken={() => 'token'} errorText={(error: ApiError) => error.code} />)
      expect(await screen.findByText('安装中')).toBeInTheDocument()
      status = 500
      await act(async () => vi.advanceTimersByTimeAsync(3100))
      expect(await screen.findByText(/安装任务状态更新失败：internal_error/)).toBeInTheDocument()
      expect(screen.getByText('安装中')).toBeInTheDocument()
      status = 403
      await act(async () => vi.advanceTimersByTimeAsync(3100))
      expect(await screen.findByText(/安装任务状态更新失败：forbidden/)).toBeInTheDocument()
      await waitFor(() => expect(screen.queryByText('安装中')).not.toBeInTheDocument())
    } finally {
      vi.useRealTimers()
    }
  })

  it('sends one confirm per click while the request is pending', async () => {
    let confirms = 0
    let release: (() => void) | undefined
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      if (String(input).endsWith('/confirm-host-key')) {
        confirms += 1
        return new Promise<Response>((resolve) => { release = () => void reply(job({ state: 'pending', host_key_confirmed: true })).then(resolve) })
      }
      return reply({ items: [job({})] })
    })
    const user = userEvent.setup()
    renderWithProviders(<NodeSSHInstall getAccessToken={() => 'token'} errorText={(error: ApiError) => error.code} />)
    const confirm = await screen.findByRole('button', { name: '确认指纹并安装' })
    await user.click(confirm)
    await user.click(confirm)
    expect(confirms).toBe(1)
    release?.()
    expect(await screen.findByText('排队中')).toBeInTheDocument()
  })
})
