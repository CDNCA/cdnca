import { act, screen, waitFor } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'

import { SessionBootstrap } from '../auth/SessionBootstrap'
import { useSessionStore } from '../auth/session'
import { useNavigate, type NavigateFunction } from 'react-router-dom'
import { authResponse, principal } from '../test/fixtures'
import { renderWithProviders } from '../test/render'

afterEach(() => vi.restoreAllMocks())

const settleImports = () => act(async () => { await vi.dynamicImportSettled() })

it.each(['/login', '/register', '/sso/bridge', '/forgot-password', '/reset-password', '/forget-password'])('skips anonymous session refresh on %s', (path) => {
  const fetchSpy = vi.spyOn(globalThis, 'fetch')
  renderWithProviders(<SessionBootstrap><div>public page</div></SessionBootstrap>, [path])

  expect(screen.getByText('public page')).toBeInTheDocument()
  expect(fetchSpy).not.toHaveBeenCalled()
})

it('keeps session refresh enabled on protected paths', async () => {
  const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(new Response(JSON.stringify({
    error: { code: 'invalid_session' },
  }), { status: 401, headers: { 'Content-Type': 'application/json' } }))

  renderWithProviders(<SessionBootstrap><div>protected page</div></SessionBootstrap>, ['/site/list'])

  expect(await screen.findByText('protected page')).toBeInTheDocument()
  expect(fetchSpy).toHaveBeenCalledTimes(1)
  expect(fetchSpy.mock.calls[0]?.[0]).toBe('/v1/auth/refresh')
})

// a restored administrator session on the overview starts the
// dashboard read right after the refresh, before the console shell and page load.
const admin = principal({ scope_kind: 'platform', tenant_id: null, permissions: ['platform.admin'], roles: ['platform_owner'] })
const ok = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } })

it.each(['/', '/admin-home', '/home', '/site/list'])('warms only public chart code on home routes while restoring %s', async (path) => {
  const charts = vi.fn(() => ({}))
  vi.doMock('../components/echartsRuntime', charts)
  let finish!: (response: Response) => void
  const fetch = vi.spyOn(globalThis, 'fetch').mockImplementation(() => new Promise<Response>((resolve) => { finish = resolve }))
  try {
    renderWithProviders(<SessionBootstrap><div>restored</div></SessionBootstrap>, [path])
    await settleImports()
    expect(fetch.mock.calls.map(([url]) => url)).toEqual(['/v1/auth/refresh'])
    expect(charts).toHaveBeenCalledTimes(path === '/site/list' ? 0 : 1)
  } finally {
    await act(async () => { finish(new Response('{}', { status: 401 })) })
    vi.doUnmock('../components/echartsRuntime')
  }
  expect(fetch).toHaveBeenCalledTimes(1)
})

it.each(['/admin-home', '/'])('starts the admin dashboard read right after restoring the session on %s', async (path) => {
  const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => (
    String(url) === '/v1/auth/refresh' ? ok(authResponse(admin)) : new Response('{}', { status: 503 })
  ))
  renderWithProviders(<SessionBootstrap><div>shell not loaded yet</div></SessionBootstrap>, [path])

  await waitFor(() => expect(fetchSpy.mock.calls.map(([url]) => String(url).replace(/\?.*/, ''))).toContain('/v1/admin/dashboard'))
  const dashboard = fetchSpy.mock.calls.find(([url]) => String(url).startsWith('/v1/admin/dashboard?'))
  expect(String(dashboard?.[0])).toContain('range=seven_days')
  expect(fetchSpy.mock.calls.map(([url]) => String(url))).not.toContain('/v1/auth/me')
})

it.each([
  ['a tenant user on /admin-home', principal(), '/admin-home'],
  ['an administrator on another page', admin, '/site/list'],
] as const)('does not start the admin dashboard read for %s', async (_case, user, path) => {
  const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => ok(authResponse(user)))
  renderWithProviders(<SessionBootstrap><div>restored</div></SessionBootstrap>, [path])

  expect(await screen.findByText('restored')).toBeInTheDocument()
  await settleImports()
  expect(fetchSpy.mock.calls.map(([url]) => String(url))).toEqual(['/v1/auth/refresh'])
})

const tenant = principal({ permissions: [
  'sites.read', 'certificates.read', 'billing.account.read', 'package_subscriptions.read',
  'traffic_packages.read', 'announcements.read', 'jobs.read',
] })

it.each(['/home', '/'])('starts the authorized tenant dashboard before the page mounts on %s', async (path) => {
  const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => (
    String(url) === '/v1/auth/refresh' ? ok(authResponse(tenant)) : new Response('{}', { status: 503 })
  ))
  renderWithProviders(<SessionBootstrap><div>restored</div></SessionBootstrap>, [path])
  await waitFor(() => expect(fetchSpy.mock.calls.map(([url]) => String(url))).toEqual([
    '/v1/auth/refresh', '/v1/dashboard?range=today&timezone=Asia%2FShanghai',
  ]))
})

it.each([
  ['unrelated route', tenant, '/site/list'],
  ['platform session', admin, '/home'],
  ['missing permission', principal({ permissions: tenant.permissions.slice(1) }), '/home'],
  ['missing tenant', principal({ permissions: tenant.permissions, tenant_id: null }), '/'],
] as const)('skips tenant prefetch for %s', async (_case, user, path) => {
  const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => ok(authResponse(user)))
  renderWithProviders(<SessionBootstrap><div>restored</div></SessionBootstrap>, [path])
  expect(await screen.findByText('restored')).toBeInTheDocument()
  await settleImports()
  expect(fetchSpy.mock.calls.map(([url]) => String(url))).toEqual(['/v1/auth/refresh'])
})

// The query module may arrive before authentication. Neither a late refresh
// nor a role change may fetch the old route's data under a new identity.
it('does not start a dashboard read after leaving the home route during restoration', async () => {
  let resolve!: (response: Response) => void
  const fetch = vi.spyOn(globalThis, 'fetch').mockImplementation(() => new Promise<Response>((done) => { resolve = done }))
  let navigate!: NavigateFunction
  function Entry() {
    navigate = useNavigate()
    return <SessionBootstrap><div>restored</div></SessionBootstrap>
  }
  renderWithProviders(<Entry />, ['/'])
  await settleImports()
  expect(fetch).toHaveBeenCalledTimes(1)
  await act(async () => { await navigate('/site/list') })
  await act(async () => { resolve(ok(authResponse(admin))) })
  await screen.findByText('restored')
  await settleImports()
  expect(fetch.mock.calls.map(([url]) => String(url))).toEqual(['/v1/auth/refresh'])
})

it('does not issue a dashboard read after restoration is refused', async () => {
  const fetch = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response('{}', { status: 401 }))
  renderWithProviders(<SessionBootstrap><div>signed out</div></SessionBootstrap>, ['/'])
  await screen.findByText('signed out')
  await settleImports()
  expect(useSessionStore.getState().status).toBe('anonymous')
  expect(fetch.mock.calls.map(([url]) => String(url))).toEqual(['/v1/auth/refresh'])
})

it.each([
  [admin, '/admin-home', '/v1/admin/dashboard'],
  [tenant, '/home', '/v1/dashboard'],
] as const)('starts the authorized dashboard before the page mounts on a menu navigation (case %#)', async (actor, path, expected) => {
  useSessionStore.getState().setSession(authResponse(actor), actor)
  const fetch = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response('{}', { status: 504 }))
  let navigate!: NavigateFunction
  function Entry() {
    navigate = useNavigate()
    return <SessionBootstrap><div>shell only</div></SessionBootstrap>
  }
  renderWithProviders(<Entry />, ['/site/list'])
  await settleImports()
  expect(fetch).not.toHaveBeenCalled()
  await act(async () => { await navigate(path) })
  await settleImports()
  expect(fetch.mock.calls.map(([url]) => String(url).split('?')[0])).toEqual([expected])
})
