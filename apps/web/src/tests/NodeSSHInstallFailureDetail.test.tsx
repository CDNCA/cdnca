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

  it('keeps a translated failure without pointing to a nonexistent progress line', async () => {
    showJobs([failedJob(7, [])])
    const row = await screen.findByRole('row', { name: /203\.0\.113\.7:22/ })
    expect(row).toHaveTextContent('安装脚本执行失败')
    expect(row).not.toHaveTextContent(/最后一行|install_failed/)
    expect(within(row).queryByRole('button', { name: '查看详情' })).toBeNull()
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
})
