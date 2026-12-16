import { QueryObserver } from '@tanstack/react-query'
import { waitFor } from '@testing-library/react'

import { setApiErrorObserver } from '../api/auth'
import { useSessionStore } from '../auth/session'
import { createSessionQueryClient } from '../auth/sessionQueryClient'
import { adminDashboardOwner, adminDashboardQuery, prefetchAdminDashboard } from '../pages/adminHomeDashboardQuery'
import { authResponse, principal } from '../test/fixtures'

function setup() {
  const admin = principal({ scope_kind: 'platform', tenant_id: null, permissions: ['platform.admin'] })
  useSessionStore.getState().setSession(authResponse(admin), admin)
  const client = createSessionQueryClient()
  const owner = adminDashboardOwner(admin, useSessionStore.getState().sessionEpoch)!
  const options = adminDashboardQuery(owner, 'seven_days', () => true)
  return { client, options }
}

it('keeps a recent prefetch timeout visible on mount, allowing manual retry and later revisits', async () => {
  const { client, options } = setup()
  const fetch = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response('Gateway Timeout', { status: 504 }))
  prefetchAdminDashboard(client)
  await waitFor(() => expect(client.getQueryState(options.queryKey)?.status).toBe('error'))
  const observer = new QueryObserver(client, options)
  const unsubscribe = observer.subscribe(() => undefined)
  expect(observer.getCurrentResult().error).toMatchObject({ status: 504 })
  expect(fetch).toHaveBeenCalledTimes(1)
  await observer.refetch()
  expect(fetch).toHaveBeenCalledTimes(2)
  unsubscribe()
  const failedAt = client.getQueryState(options.queryKey)!.errorUpdatedAt
  vi.spyOn(Date, 'now').mockReturnValue(failedAt + 30_000)
  const leave = new QueryObserver(client, options).subscribe(() => undefined)
  await waitFor(() => expect(fetch).toHaveBeenCalledTimes(3))
  leave()
  client.clear()
})

it.each(['fetch', 'body'])('does not report an abandoned dashboard %s as an API failure', async (stage) => {
  const { client, options } = setup()
  const report = vi.fn()
  const stop = setApiErrorObserver(report)
  let signal!: AbortSignal
  const pending = vi.fn(() => new Promise<never>((_resolve, reject) => {
    signal.addEventListener('abort', () => reject(signal.reason), { once: true })
  }))
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
    signal = init!.signal!
    if (stage === 'fetch') return pending()
    const response = new Response()
    vi.spyOn(response, 'json').mockImplementation(pending)
    return response
  })
  try {
    const unsubscribe = new QueryObserver(client, options).subscribe(() => undefined)
    await waitFor(() => expect(pending).toHaveBeenCalledOnce())
    unsubscribe()
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(signal.aborted).toBe(true)
    expect(report).not.toHaveBeenCalled()
    const abandoned = Object.assign(new Event('unhandledrejection', { cancelable: true }), { reason: signal.reason })
    window.dispatchEvent(abandoned)
    expect(abandoned.defaultPrevented).toBe(true)
    const unrelated = Object.assign(new Event('unhandledrejection', { cancelable: true }), { reason: new DOMException('Other', 'AbortError') })
    window.dispatchEvent(unrelated)
    expect(unrelated.defaultPrevented).toBe(false)
  } finally {
    stop()
    client.clear()
  }
})

it('reports an unrelated fetch failure even when it is named AbortError', async () => {
  const { client, options } = setup()
  vi.spyOn(globalThis, 'fetch').mockRejectedValue(new DOMException('Other', 'AbortError'))
  await expect(client.fetchQuery(options)).rejects.toMatchObject({ code: 'network_error' })
  client.clear()
})

it('refreshes a recent admin snapshot when a revisit crosses Shanghai midnight', () => {
  const { client, options } = setup()
  const time = vi.spyOn(Date, 'now').mockReturnValue(Date.parse('2026-12-15T15:59:55Z'))
  const fetch = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response('Timeout', { status: 504 }))
  client.setQueryData(options.queryKey, { analytics_range: 'today' })
  time.mockReturnValue(Date.parse('2026-12-15T15:59:59Z'))
  new QueryObserver(client, options).subscribe(() => undefined)()
  expect(fetch).not.toHaveBeenCalled()
  time.mockReturnValue(Date.parse('2026-12-15T16:00:01Z'))
  const leave = new QueryObserver(client, options).subscribe(() => undefined)
  expect(fetch).toHaveBeenCalledTimes(1)
  leave()
  client.clear()
})

it('does not replay a failed administrator prefetch on root redirect or menu re-entry', async () => {
  const { client, options } = setup()
  const fetch = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response('{}', { status: 504 }))
  prefetchAdminDashboard(client)
  await waitFor(() => expect(client.getQueryState(options.queryKey)?.status).toBe('error'))
  prefetchAdminDashboard(client)
  expect(fetch).toHaveBeenCalledTimes(1)
  client.clear()
})
