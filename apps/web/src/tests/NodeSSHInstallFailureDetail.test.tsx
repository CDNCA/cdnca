import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'

import type { SSHInstallJob } from '../api/nodeSSHInstall'
import { changeLocale } from '../i18n'
import NodeSSHInstall, { SSHInstallJobsTable } from '../pages/NodeSSHInstall'
import { renderWithProviders } from '../test/render'

function failedJob(index: number, progress: string[]): SSHInstallJob {
  return {
    id: `11111111-1111-4111-8111-11111111111${index}`, batch_id: '22222222-2222-4222-8222-222222222222',
    host: `203.0.113.${index}`, port: 22, username: 'root', auth_kind: 'password', node_name: '',
    host_key_sha256: `SHA256:${'A'.repeat(43)}`, host_key_confirmed: true, state: 'failed', failure_code: 'install_failed',
    progress, node_id: null, attempts: 1, created_at: '2026-10-18T00:00:00Z', started_at: null, finished_at: null,
  }
}

function showJobs(items: SSHInstallJob[]) {
  const fetch = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => Response.json({ items }))
  renderWithProviders(<NodeSSHInstall getAccessToken={() => 'test'} errorText={(error) => error.code} />)
  return fetch
}

describe('SSH install failure details', () => {
  it.each([
    { host: '203.0.113.7', cause: /未适配|不支持|不受支持|不兼容/, other: /nginx/i },
    { host: '203.0.113.8', cause: /nginx/i, other: /Ubuntu 26\.04|未适配的发行版/ },
  ])('opens the safe cause for $host even when the last line is a stage summary', async ({ host, cause, other }) => {
    const user = userEvent.setup()
    const untrusted = '[cdnca-edge] warning: password=PRIVATE_MARKER\u001b[31m\u202e'
    const last = '[cdnca-edge] ✗ [1/8] 环境预检并连接管理端 失败（本步骤已用 0:01，退出码 1）。原因与处理办法见上方 error 行'
    const fetch = showJobs([
      failedJob(7, [untrusted, '[cdnca-edge]   [不通过] 操作系统：Ubuntu 26.04.1 LTS：未适配的发行版 ubuntu 26.04',
        '[cdnca-edge]          建议：请改用 Ubuntu 24.04（推荐）', '[cdnca-edge]   [通过] 处理器架构：x86_64', last]),
      failedJob(8, [untrusted, '[cdnca-edge] error: first install refused: existing service nginx.service', last]),
    ])
    const row = await screen.findByRole('row', { name: (name) => name.includes(`${host}:22`) })
    await user.click(within(row).getByRole('button', { name: '查看详情' }))
    const dialog = await screen.findByRole('dialog', { name: '安装详情' })
    expect(dialog).toHaveTextContent(`${host}:22`)
    expect(dialog).toHaveTextContent('1/8 环境预检并连接管理端')
    expect(dialog).toHaveTextContent(cause)
    expect(dialog).toHaveTextContent('下一步')
    expect(dialog).not.toHaveTextContent(other)
    expect(document.body).not.toHaveTextContent('PRIVATE_MARKER')
    expect(document.body.textContent).not.toContain('\u001b')
    expect(document.body.textContent).not.toContain('\u202e')
    expect(fetch).toHaveBeenCalledTimes(1)
  })

  it('shows the failure reason when no progress line was recorded', async () => {
    const user = userEvent.setup()
    showJobs([failedJob(7, [])])
    const row = await screen.findByRole('row', { name: /203\.0\.113\.7:22/ })
    expect(row).toHaveTextContent('安装脚本执行失败')
    expect(row).not.toHaveTextContent(/最后一行|install_failed/)
    await user.click(within(row).getByRole('button', { name: '查看详情' }))
    const dialog = await screen.findByRole('dialog', { name: '安装详情' })
    expect(dialog).toHaveTextContent('安装脚本执行失败')
    expect(dialog).toHaveTextContent('请在目标服务器上检查本次安装日志')
  })

  it.each([
    { code: 'ssh_unreachable', reason: '无法连接目标服务器的 SSH', next: '检查服务器地址、SSH 端口' },
    { code: 'ssh_auth_failed', reason: 'SSH 登录被拒绝', next: '核对用户名、密码或私钥' },
    { code: 'install_timeout', reason: '安装任务超时', next: '先检查目标机是否已有部分安装' },
  ])('shows safe next steps for $code without a progress log', async ({ code, reason, next }) => {
    const fetch = showJobs([{ ...failedJob(7, []), failure_code: code }])
    const row = await screen.findByRole('row', { name: /203\.0\.113\.7:22/ })
    await userEvent.setup().click(within(row).getByRole('button', { name: '查看详情' }))
    const dialog = await screen.findByRole('dialog', { name: '安装详情' })
    expect(dialog).toHaveTextContent(reason)
    expect(dialog).toHaveTextContent(next)
    expect(fetch).toHaveBeenCalledTimes(1)
  })

  it.each([
    { event: 'ssh_disconnected', reason: 'SSH 连接中断', command: 'SSH 会话', next: '先核对节点是否已注册' },
    { event: 'permission_denied', reason: 'sudo 权限不足', command: '权限检查', next: '免密 sudo' },
    { event: 'script_download_failed', reason: '安装脚本下载失败', command: '下载安装脚本', next: '出站 HTTPS' },
    { event: 'download_failed', reason: '安装包或校验工具下载失败', command: '下载安装包', next: '出站 HTTPS' },
    { event: 'package_rejected', reason: '未通过签名或内容校验', command: '安装包校验', next: '不要关闭签名校验' },
  ])('explains the command and recovery for $event without echoing the remote output', async ({ event, reason, command, next }) => {
    const fetch = showJobs([failedJob(7, [
      '[cdnca-edge] [4/8] PRIVATE_MARKER', `[cdnca-edge] event: ${event}`, `[cdnca-edge] event: ${event} PRIVATE_MARKER`,
    ])])
    await userEvent.setup().click(await screen.findByRole('button', { name: '查看详情' }))
    const dialog = await screen.findByRole('dialog', { name: '安装详情' })
    expect(dialog).toHaveTextContent('4/8 下载并校验节点安装包')
    expect(dialog).toHaveTextContent(`命令类别${command}`)
    expect(dialog).toHaveTextContent(reason)
    expect(dialog).toHaveTextContent(next)
    expect(dialog).not.toHaveTextContent(/PRIVATE_MARKER|details\./)
    expect(fetch).toHaveBeenCalledTimes(1)
  })

  it('keeps migration guidance even when the CDNCA conflict precedes the last eight safe events', async () => {
    const user = userEvent.setup()
    const fetch = showJobs([failedJob(7, [
      '[cdnca-edge] [NODE_CONFLICT_CDNCA_PATH] PRIVATE_MARKER',
      ...Array(6).fill(['[cdnca-edge] event: third_party_service', '[cdnca-edge] event: port_conflict']).flat(),
      '[cdnca-edge] event: port_conflict', '[cdnca-edge] event: install_failed',
    ])])
    await user.click(await screen.findByRole('button', { name: '查看详情' }))
    const dialog = await screen.findByRole('dialog', { name: '安装详情' })
    expect(dialog).toHaveTextContent('节点所需端口已被占用')
    expect(dialog).toHaveTextContent('维护升级 → 节点设置 → 更换主控连接地址')
    expect(dialog).toHaveTextContent('install-node.sh check')
    expect(dialog).toHaveTextContent('节点列表 → 更多 → 重装此节点')
    expect(dialog).toHaveTextContent(/空白.*注册成功.*旧证书/)
    expect(dialog).toHaveTextContent('更换主控实例')
    expect(dialog).toHaveTextContent('排流')
    expect(dialog).toHaveTextContent('可恢复的备份')
    await user.click(within(dialog).getByText('查看默认卸载命令'))
    expect(dialog).toHaveTextContent('sudo /usr/libexec/cdnca-edge-agent/uninstall.sh')
    expect(dialog).toHaveTextContent('保留节点身份')
    expect(within(dialog).getAllByRole('listitem')).toHaveLength(8)
    expect(dialog).not.toHaveTextContent(/--purge|--reinstall|PRIVATE_MARKER|details\./)
    await user.click(within(dialog).getByRole('button', { name: '复制诊断' }))
    const copied = await navigator.clipboard.readText()
    expect(copied).toContain('节点所需端口已被占用')
    expect(copied).toContain('检测到可能冲突的第三方服务')
    expect(copied).not.toMatch(/203\.0\.113|root|SHA256|PRIVATE_MARKER|uninstall|cdnca-edge|NODE_CONFLICT/)
    expect(fetch).toHaveBeenCalledTimes(1)
  })

  it.each([
    { event: 'existing_cdnca', reason: '已有 CDNCA 节点或安装文件', raw: 'first install refused: existing path /var/lib/cdnca-edge-agent' },
    { event: 'third_party_service', reason: '可能冲突的第三方服务', raw: 'first install refused: existing service custom-proxy.service' },
    { event: 'download_failed', reason: '安装包或校验工具下载失败', raw: 'unable to download a valid native node release' },
  ])('shows only the translated safe event for $event', async ({ event, reason, raw }) => {
    const user = userEvent.setup()
    showJobs([failedJob(7, [`[cdnca-edge] event: ${event}`, `[cdnca-edge] error: ${raw} PRIVATE_MARKER`])])
    const row = await screen.findByRole('row', { name: /203\.0\.113\.7:22/ })
    await user.click(within(row).getByRole('button', { name: '查看详情' }))
    const dialog = await screen.findByRole('dialog', { name: '安装详情' })
    expect(dialog).toHaveTextContent(reason)
    expect(dialog).not.toHaveTextContent(/PRIVATE_MARKER|first install refused|native node release/)
    if (event !== 'existing_cdnca') expect(dialog).not.toHaveTextContent(/重装此节点|install-node\.sh check/)
  })

  it.each([
    { lines: ['[cdnca-edge] event: downloading'], reason: '安装脚本执行失败' },
    { lines: ['[cdnca-edge] event: installed'], reason: '安装脚本执行失败' },
    { lines: ['[cdnca-edge]   [PASS] Ports: free'], reason: '安装脚本执行失败' },
    { lines: ['[cdnca-edge]   [通过] 端口占用：续装：跳过'], reason: '安装脚本执行失败' },
    { lines: ['[cdnca-edge] error: first install refused: existing path /usr/local/openresty'], reason: '已有文件' },
    { lines: ['[cdnca-edge] error: first install refused: existing path /tmp/my-cdnca-backup'], reason: '已有文件' },
    { lines: ['[cdnca-edge] error: first install refused: existing service openresty.service'], reason: '第三方服务' },
    { lines: ['[cdnca-edge] event: existing_cdnca', '[cdnca-edge] event: install_failed'], reason: '已有 CDNCA 节点或安装文件' },
    { lines: ['[cdnca-edge] event: unknown_service'], reason: '无法确认服务归属' },
    { lines: ['[cdnca-edge]   [FAIL] Memory: PRIVATE_MARKER'], reason: '未通过安装前检测' },
    { lines: ['PRIVATE_MARKER first install refused: existing service nginx.service'], reason: '安装脚本执行失败' },
  ])('shows a safe, specific reason for $lines', async ({ lines, reason }) => {
    const fetch = showJobs([failedJob(7, lines)])
    const row = await screen.findByRole('row', { name: /203\.0\.113\.7:22/ })
    await userEvent.setup().click(within(row).getByRole('button', { name: '查看详情' }))
    const dialog = await screen.findByRole('dialog', { name: '安装详情' })
    expect(dialog).toHaveTextContent(reason)
    expect(dialog).not.toHaveTextContent(/PRIVATE_MARKER|details\./)
    expect(fetch).toHaveBeenCalledTimes(1)
  })

  it('keeps the latest known step through untrusted output without echoing unknown text or codes', async () => {
    const untrusted = '[cdnca-edge] warning: token=PRIVATE_MARKER\u202e'
    showJobs([
      { ...failedJob(7, ['[cdnca-edge] [1/8] Preflight checks', '[cdnca-edge] [4/8] Download and verify the node package', untrusted]), state: 'running', failure_code: '' },
      { ...failedJob(8, [untrusted]), state: 'running', failure_code: '' },
      { ...failedJob(9, [untrusted]), failure_code: 'PRIVATE_MARKER' },
    ])
    expect(await screen.findByRole('row', { name: /203\.0\.113\.7:22/ })).toHaveTextContent('4/8 下载并校验节点安装包')
    expect(document.body).not.toHaveTextContent(/PRIVATE_MARKER|Download and verify/)
  })

  it('falls back to local guidance and drops the selected details when the job disappears', async () => {
    const user = userEvent.setup()
    const job = failedJob(7, ['[cdnca-edge] error: PRIVATE_MARKER\u001b[31m', '[cdnca-edge] [9/8] PRIVATE_MARKER'])
    const table = (jobs: SSHInstallJob[]) => <SSHInstallJobsTable jobs={jobs} acting={[]} onAct={vi.fn()} />
    const view = render(table([job]))
    await user.click(screen.getByRole('button', { name: '查看详情' }))
    const dialog = await screen.findByRole('dialog', { name: '安装详情' })
    expect(dialog).toHaveTextContent('安装脚本执行失败')
    expect(dialog).toHaveTextContent('安装日志')
    expect(dialog).not.toHaveTextContent(/PRIVATE_MARKER|9\/8/)
    view.rerender(table([]))
    expect(screen.queryByText('203.0.113.7:22')).toBeNull()
  })

  it.each([
    { language: 'en-US', action: 'View details', title: 'Installation details', reason: /not supported|unsupported/i },
    { language: 'zh-TW', action: '查看詳情', title: '安裝詳情', reason: /操作系統版本不受支持/ },
  ] as const)('localizes English preflight output in $language', async ({ language, action, title, reason }) => {
    await changeLocale(language)
    const user = userEvent.setup()
    showJobs([failedJob(7, ['[cdnca-edge]   [FAIL] Operating system: Ubuntu 26.04.1 LTS: unsupported distribution ubuntu 26.04'])])
    await user.click(await screen.findByRole('button', { name: action }))
    expect(await screen.findByRole('dialog', { name: title })).toHaveTextContent(reason)
  })

  it.each([
    { language: 'zh-CN', action: '查看详情', title: '安装详情', reason: /SSH 登录被拒绝/, next: /核对用户名、密码或私钥/ },
    { language: 'zh-TW', action: '查看詳情', title: '安裝詳情', reason: /SSH 登錄被拒絕/, next: /核對用戶名、密碼或私鑰/ },
    { language: 'en-US', action: 'View details', title: 'Installation details', reason: /SSH login was denied/, next: /Check the user, password or private key/ },
  ] as const)('localizes safe SSH authentication guidance in $language', async ({ language, action, title, reason, next }) => {
    await changeLocale(language)
    const user = userEvent.setup()
    showJobs([{ ...failedJob(7, []), failure_code: 'ssh_auth_failed' }])
    const row = await screen.findByRole('row', { name: /203\.0\.113\.7:22/ })
    await user.click(within(row).getByRole('button', { name: action }))
    const dialog = await screen.findByRole('dialog', { name: title })
    expect(dialog).toHaveTextContent(reason)
    expect(dialog).toHaveTextContent(next)
  })
})
