import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import type { SiteBasicConfig, SiteDetail, SiteOriginPool } from '../../api/sites'
import i18n from '../../i18n'
import { renderWithProviders } from '../../test/render'
import BasicSiteTab from './BasicSiteTab'

const basic: SiteBasicConfig = {
  package_id: null, package_name: null, group_id: null, group_name: null, domains: ['www.example.com'], http_enabled: true,
  http_listen_ports: ['80'], https_listen_ports: ['443'], ipv6_enabled: false, tls_protocols: ['TLSv1.2', 'TLSv1.3'],
  origins: ['192.0.2.1'], cname: 'old.current.example.com', cname_state: 'pending', cname_domain: 'next.example.com',
  cname_task_id: '11111111-1111-4111-8111-111111111111', cname_current_revision: 30, cname_lkg_revision: 14,
  https_enabled: false, enabled: true, status: 'active', sync_status: 'synced', is_default: false,
}
const pool: SiteOriginPool = {
  origins: [{ host: '192.0.2.1', port: 80, weight: 1, enabled: true }], balance_method: 'round_robin',
  failover_tries: 1, connect_timeout_ms: 3000, read_timeout_ms: 30000, failback_mode: 'auto',
}
const detail: SiteDetail = {
  id: '66666666-6666-4666-8666-666666666666', version: 3, owner: null, created_at: '2026-12-10T00:00:00Z',
  updated_at: '2026-12-10T00:00:00Z', lock: { locked: false, reason: null, locked_at: null, operator: null },
  listener_state: { ipv6_desired_enabled: false, ipv6_runtime_state: 'disabled' }, basic, origin_pool: pool,
}

function show(value: SiteBasicConfig) {
  return renderWithProviders(<BasicSiteTab role="admin" canManageDNS errors={{}} originPool={pool} value={value}
    detail={{ ...detail, basic: value }} onChange={vi.fn()} onBlockedAction={vi.fn()} onOriginChange={vi.fn()} />)
}

beforeEach(async () => { await i18n.changeLanguage('zh-CN') })

describe('site CNAME transition display', () => {
  it.each(['current.example.com', 'next.example.com'])('keeps the current address distinct while generating under %s', async (domain) => {
    const user = userEvent.setup()
    const copy = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined)
    show({ ...basic, cname_domain: domain })
    expect(screen.getByText('当前 CNAME')).toBeInTheDocument()
    expect(screen.getByText(basic.cname)).toBeInTheDocument()
    expect(screen.getByText(`正在生成 ${domain} 下的新 CNAME`)).toBeInTheDocument()
    expect(screen.queryByText(/自动生成主机名/)).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: i18n.t('sites:edit.basic.actions.copyCname') }))
    expect(copy).toHaveBeenCalledWith(basic.cname)
  })

  it('keeps a pending task stall visible when an old address exists', async () => {
    const user = userEvent.setup()
    show({ ...basic, cname_pending_code: 'cname_stalled' })
    await user.click(screen.getByTestId('site-cname-stalled'))
    const dialog = await screen.findByRole('dialog', { name: '生成中（已停滞）' })
    expect(within(dialog).getByTestId('cname-pending-reason')).toHaveTextContent('超过 15 分钟仍未完成')
    expect(within(dialog).getByRole('button', { name: '去任务中心' })).toBeInTheDocument()
  })

  it('keeps the current address copyable when generation under another domain fails', async () => {
    const user = userEvent.setup()
    const copy = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined)
    show({ ...basic, cname_state: 'failed', cname_failure_code: 'dns_reconcile_failed' })
    expect(screen.getByText('当前 CNAME')).toBeInTheDocument()
    expect(screen.getByText('未能生成 next.example.com 下的新 CNAME')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: i18n.t('sites:edit.basic.actions.copyCname') }))
    expect(copy).toHaveBeenCalledWith(basic.cname)
    await user.click(screen.getByRole('button', { name: 'CNAME 生成失败' }))
    const dialog = await screen.findByRole('dialog', { name: 'CNAME 生成失败' })
    expect(within(dialog).getByTestId('cname-failure-text')).not.toHaveTextContent('原因未知')
    expect(within(dialog).getByRole('button', { name: '去任务中心' })).toBeInTheDocument()
  })

  it('does not invent a current address or desired domain on first allocation', () => {
    show({ ...basic, cname: '', cname_domain: undefined, cname_lkg_revision: null })
    expect(screen.queryByText('当前 CNAME')).not.toBeInTheDocument()
    expect(screen.queryByText(/下的新 CNAME/)).not.toBeInTheDocument()
    expect(screen.getByTestId('site-cname-pending')).toHaveTextContent('生成中')
  })

  it('does not add transition labels to a completed CNAME', () => {
    show({ ...basic, cname_state: 'done' })
    expect(screen.getByText(basic.cname)).toBeInTheDocument()
    expect(screen.queryByText('当前 CNAME')).not.toBeInTheDocument()
    expect(screen.queryByText(/下的新 CNAME/)).not.toBeInTheDocument()
  })
})
