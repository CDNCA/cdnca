import { fireEvent, screen, waitFor } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { useSessionStore } from '../auth/session'
import AccountSubscriptionsPage from '../pages/AccountSubscriptionsPage'
import { authResponse, principal } from '../test/fixtures'
import { renderWithProviders } from '../test/render'

const row = (event_type: string) => ({ event_type, sms_enabled: false, email_enabled: false,
  sms_supported: true, email_supported: true, revision: 7, changed: false })
const root = '/v1/account/notification-subscriptions'
function mountBatch(mode: 'good' | 'refused' | 'legacy' | 'misordered') {
  const user = principal({})
  useSessionStore.getState().setSession({ ...authResponse(user), access_token: 'sub-token' }, user)
  const read = vi.fn(async (path: string, init?: RequestInit) => {
    const event = path.split('/').pop()!
    if (init?.method === 'PUT') return Response.json({ ...row(event), email_enabled: true, revision: 8, changed: true })
    if (path.startsWith(`${root}?`)) {
      const events = new URL(path, 'https://example.test').searchParams.getAll('event_type')
      if (mode === 'refused' || mode === 'legacy') return Response.json({ error: { code: 'permission_denied', message: 'x', request_id: 'r-1' } }, { status: mode === 'legacy' ? 405 : 403 })
      if (mode === 'misordered') events.reverse()
      return Response.json({ items: events.map(row) })
    }
    return Response.json(row(event))
  })
  vi.stubGlobal('fetch', read)
  renderWithProviders(<AccountSubscriptionsPage />, ['/account/subscribe'])
  return read
}
afterEach(() => vi.unstubAllGlobals())
it('reads 11 event rows together, keeps announcement separate, and saves only the selected revision', async () => {
  const read = mountBatch('good')
  await screen.findByRole('checkbox', { name: '证书到期 邮件提醒' })
  expect(read).toHaveBeenCalledTimes(2)
  const batch = read.mock.calls.find(([path]) => path.startsWith(`${root}?`))!
  expect(new Set(new URL(batch[0], 'https://example.test').searchParams.getAll('event_type')).size).toBe(11)
  fireEvent.click(screen.getByRole('button', { name: /更多消息类型/ }))
  const email = await screen.findByRole('checkbox', { name: '客服回复 邮件提醒' })
  fireEvent.click(email)
  await waitFor(() => expect(email).toBeChecked())
  expect(read).toHaveBeenCalledTimes(3)
  expect(read.mock.calls[2][0]).toBe(`${root}/ticket.replied`)
  expect(new Headers(read.mock.calls[2][1]?.headers).get('If-Match')).toBe('"7"')
})
it('limits fallback to missing collection endpoints', async () => {
  const read = mountBatch('legacy')
  await screen.findByRole('checkbox', { name: '证书到期 邮件提醒' })
  await waitFor(() => expect(read).toHaveBeenCalledTimes(13))
})
it.each(['refused', 'misordered'] as const)('does not present or individually re-read %s batch rows', async (mode) => {
  const read = mountBatch(mode)
  await screen.findByRole('button', { name: '证书到期 重试' }, { timeout: 4000 })
  expect(screen.queryByRole('checkbox', { name: '证书到期 邮件提醒' })).toBeNull()
  expect(read.mock.calls.filter(([path]) => !path.includes('?'))).toHaveLength(1)
})
