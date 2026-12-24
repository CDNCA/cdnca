import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { ApiError } from '../api/auth'
import { notificationsApi } from '../api/notifications'
import { useSessionStore } from '../auth/session'
import AccountSubscriptionsPage from '../pages/AccountSubscriptionsPage'
import { authResponse, principal } from '../test/fixtures'
import { renderWithProviders } from '../test/render'

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

const subscription = (event_type: string, revision = 0, supported = { sms: true, email: true }) => ({ event_type, sms_enabled: false, email_enabled: false,
  sms_supported: supported.sms, email_supported: supported.email, revision, changed: false })

beforeEach(() => {
  vi.spyOn(notificationsApi, 'listSubscriptions').mockRejectedValue(new ApiError('Not Found', 404, 'not_found'))
})
afterEach(() => vi.unstubAllGlobals())

// fix-notifsub：公告与其余事件在"更多消息类型"折叠区里，默认收起。
async function openMore() {
  fireEvent.click(await screen.findByRole('button', { name: /更多消息类型/ }))
  return screen.findByRole('table', { name: /更多消息类型/ })
}

describe('AccountSubscriptionsPage event rows', () => {
  it('requests only community events and saves one checkbox with the current revision', async () => {
    const user = principal({})
    useSessionStore.getState().setSession({ ...authResponse(user), access_token: 'sub-token' }, user)
    const fetchMock = vi.fn(async (path: string, init?: RequestInit) => {
      const event = decodeURIComponent(path.split('/').pop()!)
      if (init?.method === 'PUT') return json({ ...subscription(event, 1), email_enabled: true, changed: true })
      return json(subscription(event))
    })
    vi.stubGlobal('fetch', fetchMock)
    renderWithProviders(<AccountSubscriptionsPage />, ['/account/subscribe'])
    await screen.findByRole('checkbox', { name: '证书到期 邮件提醒' })
    expect(screen.getAllByRole('table')).toHaveLength(1)
    await waitFor(() => expect(fetchMock.mock.calls.some(([path]) => path.endsWith('/ticket.status_changed'))).toBe(true))
    const reads = fetchMock.mock.calls.filter(([, i]) => !i?.method).map(([path]) => path)
    expect(reads).toHaveLength(12)
    expect(reads.filter((path) => path.includes('/package.'))).toEqual(['/v1/account/notification-subscriptions/package.monitor.cc_rule_auto_switch'])
    for (const label of ['防护规则切换', '证书到期']) {
      expect(screen.getByText(label)).toBeInTheDocument()
    }
    expect(screen.getAllByRole('columnheader').map((cell) => cell.textContent)).toEqual(['提醒类型', '手机提醒', '邮件提醒'])
    expect(screen.getAllByRole('row')).toHaveLength(1 + 2)
    expect(screen.queryByText('套餐与工单通知')).not.toBeInTheDocument()
    // 顶部「提醒项 / 邮件开启」计数胶囊已删。
    expect(document.querySelector('.account-subscriptions-stats')).toBeNull()
    expect(screen.queryByText('提醒项')).not.toBeInTheDocument()
    const more = await openMore()
    for (const label of ['公告发布', '工单已提交', '工单状态变化', 'WAF 自动排除已生效', 'WAF 自动排除已撤销', 'WAF 自动排除已到期']) {
      expect(within(more).getByText(label)).toBeInTheDocument()
    }
    expect(within(more).getByText(/网站攻击告警/)).toBeInTheDocument()
    expect(within(more).getAllByRole('row')).toHaveLength(1 + 8)
    const email = screen.getByRole('checkbox', { name: '客服回复 邮件提醒' })
    fireEvent.click(email)
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(
      '/v1/account/notification-subscriptions/ticket.replied', expect.objectContaining({ method: 'PUT' })))
    const [, init] = fetchMock.mock.calls.find(([, i]) => i?.method === 'PUT')!
    expect(JSON.parse(init!.body as string)).toEqual({ sms_enabled: false, email_enabled: true })
    expect(new Headers(init!.headers).get('If-Match')).toBe('"0"')
    await waitFor(() => expect(email).toBeChecked())
    expect(screen.queryByText('邮件开启')).not.toBeInTheDocument()
  })

  // fix-ticket2（546）：服务端为工单事件给出 inbox_enabled 时多一列站内信；只有工单行有开关，
  // 切换邮件时把当前站内信值一起带上，切换站内信只改站内信。
  it('shows the in-app column for ticket events and keeps it on email writes', async () => {
    const user = principal({})
    useSessionStore.getState().setSession({ ...authResponse(user), access_token: 'sub-token' }, user)
    const fetchMock = vi.fn(async (path: string, init?: RequestInit) => {
      const event = decodeURIComponent(path.split('/').pop()!)
      const base = { ...subscription(event), ...(event.startsWith('ticket.') ? { inbox_enabled: true } : {}) }
      if (init?.method === 'PUT') return json({ ...base, ...JSON.parse(init.body as string), revision: 1, changed: true })
      return json(base)
    })
    vi.stubGlobal('fetch', fetchMock)
    renderWithProviders(<AccountSubscriptionsPage />, ['/account/subscribe'])
    await screen.findByRole('checkbox', { name: '证书到期 邮件提醒' })
    // 主表没有工单事件，不出站内信列。
    expect(screen.getAllByRole('columnheader').map((cell) => cell.textContent)).toEqual(['提醒类型', '手机提醒', '邮件提醒'])
    const more = await openMore()
    const inbox = screen.getByRole('checkbox', { name: '客服回复 站内信' })
    expect(inbox).toBeChecked()
    expect(within(more).getAllByRole('columnheader').map((cell) => cell.textContent)).toEqual(['提醒类型', '手机提醒', '邮件提醒', '站内信'])
    expect(within(within(more).getByText('公告发布').closest('tr')!).getAllByRole('checkbox')).toHaveLength(2)
    fireEvent.click(screen.getByRole('checkbox', { name: '客服回复 邮件提醒' }))
    await waitFor(() => expect(fetchMock.mock.calls.some(([, i]) => i?.method === 'PUT')).toBe(true))
    const [, first] = fetchMock.mock.calls.find(([, i]) => i?.method === 'PUT')!
    expect(JSON.parse(first!.body as string)).toEqual({ sms_enabled: false, email_enabled: true, inbox_enabled: true })
  })

  // vis-2：平台没开通的渠道整列隐藏；只要有一行支持某渠道，该列就显示，不支持的行留空不放假开关。
  it('hides a channel column no row supports and leaves unsupported cells empty', async () => {
    const user = principal({})
    useSessionStore.getState().setSession({ ...authResponse(user), access_token: 'sub-token' }, user)
    vi.stubGlobal('fetch', vi.fn(async (path: string) => {
      const event = decodeURIComponent(path.split('/').pop()!)
      return json(subscription(event, 0, { sms: false, email: event !== 'ticket.created' }))
    }))
    renderWithProviders(<AccountSubscriptionsPage />, ['/account/subscribe'])
    await openMore()
    await screen.findByRole('checkbox', { name: '客服回复 邮件提醒' })
    expect(screen.queryByRole('columnheader', { name: '手机提醒' })).not.toBeInTheDocument()
    expect(screen.queryByRole('checkbox', { name: /手机提醒/ })).not.toBeInTheDocument()
    expect(screen.queryByText('手机开启')).not.toBeInTheDocument()
    const row = screen.getByText('工单已提交').closest('tr')!
    expect(within(row).queryByRole('checkbox')).not.toBeInTheDocument()
  })

  it('shows only the operator ticket events after the announcement to a platform member who works tickets', async () => {
    const admin = principal({ scope_kind: 'platform', tenant_id: null, roles: ['custom'], permissions: ['tickets.manage'] })
    useSessionStore.getState().setSession({ ...authResponse(admin), access_token: 'sub-token' }, admin)
    const fetchMock = vi.fn(async (path: string) => json({ ...subscription(decodeURIComponent(path.split('/').pop()!)),
      email_enabled: true }))
    vi.stubGlobal('fetch', fetchMock)
    renderWithProviders(<AccountSubscriptionsPage />, ['/account/subscribe'])
    expect(await screen.findByRole('checkbox', { name: '有新工单 邮件提醒' })).toBeChecked()
    expect(screen.getByText('用户回复了工单')).toBeInTheDocument()
    expect(screen.queryByText('证书到期')).not.toBeInTheDocument()
    expect(fetchMock.mock.calls.map(([path]) => path).sort()).toEqual([
      '/v1/account/notification-subscriptions/announcement.published',
      '/v1/account/notification-subscriptions/ticket.staff.created',
      '/v1/account/notification-subscriptions/ticket.staff.overdue',
      '/v1/account/notification-subscriptions/ticket.staff.replied',
    ])
  })

  it('reads only the announcement row for a platform member without ticket permission', async () => {
    const admin = principal({ scope_kind: 'platform', tenant_id: null, roles: ['custom'], permissions: ['sites.read'] })
    useSessionStore.getState().setSession({ ...authResponse(admin), access_token: 'sub-token' }, admin)
    const fetchMock = vi.fn(async (path: string) => json(subscription(decodeURIComponent(path.split('/').pop()!))))
    vi.stubGlobal('fetch', fetchMock)
    renderWithProviders(<AccountSubscriptionsPage />, ['/account/subscribe'])
    expect(await screen.findByRole('checkbox', { name: '公告发布 邮件提醒' })).toBeInTheDocument()
    expect(fetchMock.mock.calls.map(([path]) => path)).toEqual(['/v1/account/notification-subscriptions/announcement.published'])
  })

  // 公告单独读取，其余事件最多同时读 4 个。
  it('reads the event rows at most four at a time', async () => {
    const user = principal({})
    useSessionStore.getState().setSession({ ...authResponse(user), access_token: 'sub-token' }, user)
    let active = 0
    let peak = 0
    vi.stubGlobal('fetch', vi.fn(async (path: string) => {
      const event = decodeURIComponent(path.split('/').pop()!)
      if (event === 'announcement.published') return json(subscription(event))
      active += 1
      peak = Math.max(peak, active)
      await new Promise((resolve) => setTimeout(resolve, 5))
      active -= 1
      return json(subscription(event))
    }))
    renderWithProviders(<AccountSubscriptionsPage />, ['/account/subscribe'])
    await openMore()
    await screen.findByRole('checkbox', { name: '工单状态变化 邮件提醒' })
    await waitFor(() => expect(screen.getAllByRole('checkbox', { name: /邮件提醒/ })).toHaveLength(2 + 8))
    expect(peak).toBeGreaterThan(1)
    expect(peak).toBeLessThanOrEqual(4)
  })

  // notif-sub A7：读取失败的行不消失，显示是哪一项失败并可单项重试；重试成功后恢复开关。
  it('keeps a failed row with its own error and retry, and restores it once the read succeeds', async () => {
    const user = principal({})
    useSessionStore.getState().setSession({ ...authResponse(user), access_token: 'sub-token' }, user)
    let failing = true
    const fetchMock = vi.fn(async (path: string) => {
      const event = decodeURIComponent(path.split('/').pop()!)
      if (event === 'ticket.replied' && failing) {
        return json({ error: { code: 'internal_error', message: 'internal_error', request_id: 'r-1' } }, 500)
      }
      return json(subscription(event))
    })
    vi.stubGlobal('fetch', fetchMock)
    renderWithProviders(<AccountSubscriptionsPage />, ['/account/subscribe'])
    const more = await openMore()
    const retry = await screen.findByRole('button', { name: '客服回复 重试' }, { timeout: 4000 })
    const row = screen.getByText('客服回复').closest('tr')!
    expect(within(row).getByText(/读取失败（internal_error）/)).toBeInTheDocument()
    expect(within(row).queryByRole('checkbox')).not.toBeInTheDocument()
    expect(within(more).getAllByRole('row')).toHaveLength(1 + 8)
    // 一次自动重试：失败事件共读 2 次。
    expect(fetchMock.mock.calls.filter(([path]) => String(path).endsWith('/ticket.replied'))).toHaveLength(2)
    failing = false
    fireEvent.click(retry)
    expect(await screen.findByRole('checkbox', { name: '客服回复 邮件提醒' })).toBeInTheDocument()
    expect(within(screen.getByText('客服回复').closest('tr')!).queryByText(/读取失败/)).not.toBeInTheDocument()
  })

  it('does not retry a deterministic refusal of one row', async () => {
    const user = principal({})
    useSessionStore.getState().setSession({ ...authResponse(user), access_token: 'sub-token' }, user)
    const fetchMock = vi.fn(async (path: string) => {
      const event = decodeURIComponent(path.split('/').pop()!)
      if (event === 'ticket.replied') return json({ error: { code: 'notification_not_found', message: 'x', request_id: 'r-2' } }, 404)
      return json(subscription(event))
    })
    vi.stubGlobal('fetch', fetchMock)
    renderWithProviders(<AccountSubscriptionsPage />, ['/account/subscribe'])
    await openMore()
    expect(await screen.findByRole('button', { name: '客服回复 重试' })).toBeInTheDocument()
    expect(fetchMock.mock.calls.filter(([path]) => String(path).endsWith('/ticket.replied'))).toHaveLength(1)
  })

  // 平台未开通邮件短信时，站内信仍可用，消息订阅表与
  // "更多消息类型"必须照常可达；只隐藏邮件/短信列。工单通知抽屉改的是同一份值。
  it('keeps the in-app subscriptions reachable when the platform has no email or SMS channel', async () => {
    const user = principal({})
    useSessionStore.getState().setSession({ ...authResponse(user), access_token: 'sub-token' }, user)
    const fetchMock = vi.fn(async (path: string, init?: RequestInit) => {
      const event = decodeURIComponent(path.split('/').pop()!)
      const base = { ...subscription(event, 0, { sms: false, email: false }), ...(event.startsWith('ticket.') ? { inbox_enabled: true } : {}) }
      if (init?.method === 'PUT') return json({ ...base, ...JSON.parse(init.body as string), revision: 1, changed: true })
      return json(base)
    })
    vi.stubGlobal('fetch', fetchMock)
    renderWithProviders(<AccountSubscriptionsPage />, ['/account/subscribe'])
    const more = await openMore()
    const inbox = await within(more).findByRole('checkbox', { name: '客服回复 站内信' })
    expect(inbox).toBeChecked()
    expect(within(more).getAllByRole('columnheader').map((cell) => cell.textContent)).toEqual(['提醒类型', '站内信'])
    expect(screen.queryByRole('checkbox', { name: /邮件提醒|手机提醒/ })).not.toBeInTheDocument()
    // 邮件短信未开通的说明留在页面上，不再把站内信判成"没有提醒方式"。
    expect(screen.getByText('平台暂未开通邮件和短信提醒，站内信仍可设置')).toBeInTheDocument()
    expect(screen.queryByText('平台暂未开通提醒方式')).not.toBeInTheDocument()
    fireEvent.click(inbox)
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(
      '/v1/account/notification-subscriptions/ticket.replied', expect.objectContaining({ method: 'PUT' })))
    const [, put] = fetchMock.mock.calls.find(([, i]) => i?.method === 'PUT')!
    expect(JSON.parse(put!.body as string)).toEqual({ sms_enabled: false, email_enabled: false, inbox_enabled: false })
    await waitFor(() => expect(inbox).not.toBeChecked())
  })

  // 已勾选但本人未绑定邮箱/手机号的渠道旁提示收不到，并链到个人资料绑定。
  it('warns next to a subscribed channel whose own contact is not bound', async () => {
    const user = principal({})
    useSessionStore.getState().setSession({ ...authResponse(user), access_token: 'sub-token' }, user)
    vi.stubGlobal('fetch', vi.fn(async (path: string) => {
      const event = decodeURIComponent(path.split('/').pop()!)
      return json({ ...subscription(event), email_enabled: true, sms_enabled: event.startsWith('certificate.'),
        email_bound: false, phone_bound: true })
    }))
    renderWithProviders(<AccountSubscriptionsPage />, ['/account/subscribe'])
    await screen.findByRole('checkbox', { name: '证书到期 邮件提醒' })
    const ccSwitch = screen.getByText('防护规则切换').closest('tr')!
    expect(within(ccSwitch).getByText('未绑定邮箱，收不到')).toBeInTheDocument()
    expect(within(ccSwitch).getByRole('link', { name: '去绑定' })).toHaveAttribute('href', '/account/user')
    // 手机号已绑定：短信列不提示；未勾选的渠道也不提示。
    expect(within(screen.getByText('证书到期').closest('tr')!).queryByText(/未绑定手机号/)).not.toBeInTheDocument()
    expect(within(ccSwitch).queryByText(/未绑定手机号/)).not.toBeInTheDocument()
  })

  it('warns about an unbound phone only where SMS is subscribed', async () => {
    const user = principal({})
    useSessionStore.getState().setSession({ ...authResponse(user), access_token: 'sub-token' }, user)
    vi.stubGlobal('fetch', vi.fn(async (path: string) => {
      const event = decodeURIComponent(path.split('/').pop()!)
      return json({ ...subscription(event), sms_enabled: event.startsWith('certificate.'), email_bound: true, phone_bound: false })
    }))
    renderWithProviders(<AccountSubscriptionsPage />, ['/account/subscribe'])
    await screen.findByRole('checkbox', { name: '证书到期 手机提醒' })
    expect(within(screen.getByText('证书到期').closest('tr')!).getByText('未绑定手机号，收不到')).toBeInTheDocument()
    expect(within(screen.getByText('防护规则切换').closest('tr')!).queryByText(/未绑定/)).not.toBeInTheDocument()
  })

  // 没有任何可用渠道（站内信也没有）时才显示"暂未开通提醒方式"。
  it('says no channel is available only when neither in-app nor external channels exist', async () => {
    const user = principal({})
    useSessionStore.getState().setSession({ ...authResponse(user), access_token: 'sub-token' }, user)
    vi.stubGlobal('fetch', vi.fn(async (path: string) =>
      json(subscription(decodeURIComponent(path.split('/').pop()!), 0, { sms: false, email: false }))))
    renderWithProviders(<AccountSubscriptionsPage />, ['/account/subscribe'])
    expect(await screen.findByText('平台暂未开通提醒方式')).toBeInTheDocument()
    expect(screen.queryByRole('checkbox')).not.toBeInTheDocument()
  })

  // 原请求暂时 500、自动重试成功：不用点击就恢复显示，也不留错误。
  it('recovers a row on its own after a transient failure', async () => {
    const user = principal({})
    useSessionStore.getState().setSession({ ...authResponse(user), access_token: 'sub-token' }, user)
    let failures = 1
    vi.stubGlobal('fetch', vi.fn(async (path: string) => {
      const event = decodeURIComponent(path.split('/').pop()!)
      if (event === 'certificate.expired' && failures > 0) {
        failures -= 1
        return json({ error: { code: 'internal_error', message: 'internal_error', request_id: 'r-3' } }, 500)
      }
      return json(subscription(event))
    }))
    renderWithProviders(<AccountSubscriptionsPage />, ['/account/subscribe'])
    // 证书已过期属于"证书到期"一组：组内全部读到后该行才出开关。
    expect(await screen.findByRole('checkbox', { name: '证书到期 邮件提醒' }, { timeout: 4000 })).toBeInTheDocument()
    expect(screen.queryByText(/读取失败/)).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /重试/ })).not.toBeInTheDocument()
  })
})
