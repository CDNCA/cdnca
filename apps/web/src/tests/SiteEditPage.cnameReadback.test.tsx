import { act, fireEvent, screen, waitFor, within } from '@testing-library/react'
import { type QueryClient, useQueryClient } from '@tanstack/react-query'
import { Route, Routes } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { ApiError } from '../api/auth'
import { siteCnameApi } from '../api/siteCname'
import { sitesApi, type SiteDetail } from '../api/sites'
import { useSessionStore } from '../auth/session'
import i18n from '../i18n'
import SiteEditPage from '../pages/SiteEditPage'
import { authResponse, principal } from '../test/fixtures'
import { renderWithProviders } from '../test/render'

vi.mock('../api/siteOriginStatus', () => ({
  siteOriginStatusApi: { get: vi.fn(() => new Promise(() => {})), failback: vi.fn() },
}))
vi.mock('../api/siteGroups', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../api/siteGroups')>()
  return { ...actual, siteGroupsApi: { ...actual.siteGroupsApi, list: vi.fn(() => new Promise(() => {})) } }
})

const detail: SiteDetail = {
  id: '66666666-6666-4666-8666-666666666666', version: 1, owner: null,
  created_at: '2026-12-06T00:00:00Z', updated_at: '2026-12-06T00:00:00Z',
  lock: { locked: false, reason: null, locked_at: null, operator: null },
  listener_state: { ipv6_desired_enabled: false, ipv6_runtime_state: 'disabled' },
  basic: { package_id: null, package_name: null, group_id: null, group_name: null, domains: ['example.com'],
    http_enabled: true, http_listen_ports: ['80'], https_listen_ports: ['443'], ipv6_enabled: false,
    tls_protocols: ['TLSv1.2', 'TLSv1.3'], origins: ['192.0.2.1:80'], cname: 'old.cdn.example.com',
    cname_state: 'done', cname_mode: 'site', cname_domain: 'cdn.example.com', cname_custom_label: 'old',
    https_enabled: false, enabled: true, status: 'active', sync_status: 'synced', is_default: false },
  origin_pool: { origins: [{ host: '192.0.2.1', port: 80, weight: 1, enabled: true }], balance_method: 'round_robin',
    failover_tries: 1, connect_timeout_ms: 3000, read_timeout_ms: 30000, failback_mode: 'auto' },
}
const pending: SiteDetail = { ...detail, version: 2, basic: { ...detail.basic,
  cname_state: 'pending', cname_custom_label: undefined, cname_task_id: 'new-cname-task' } }
const done: SiteDetail = { ...pending, version: 3, basic: { ...pending.basic,
  cname_state: 'done', cname: 'new.cdn.example.com' } }

function authenticate() {
  const actor = principal({ permissions: ['sites.read', 'sites.manage', 'dns.manage'] })
  useSessionStore.getState().setSession(authResponse(actor), actor)
}

function show() {
  let client!: QueryClient
  function Capture() { client = useQueryClient(); return null }
  const view = renderWithProviders(<><Capture /><Routes>
    <Route path="/site/:id/edit" element={<SiteEditPage />} />
  </Routes></>, [`/site/${detail.id}/edit`])
  return { ...view, client }
}

function field() { return document.querySelector<HTMLElement>('.site-basic-cname')! }
async function openCname() {
  fireEvent.click(await screen.findByRole('button', { name: '更改CNAME' }))
  const dialog = await screen.findByRole('dialog', { name: '更改 CNAME' })
  const confirm = within(dialog).getByRole('button', { name: '确认更换' })
  await waitFor(() => expect(confirm).toBeEnabled())
  return confirm
}

beforeEach(async () => {
  sessionStorage.clear()
  await i18n.changeLanguage('zh-CN')
  authenticate()
  vi.spyOn(sitesApi, 'detail').mockResolvedValue(detail)
  vi.spyOn(siteCnameApi, 'options').mockResolvedValue({ domains: ['cdn.example.com'], allow_custom_label: true, follows_package: false })
  vi.spyOn(siteCnameApi, 'change').mockResolvedValue(pending)
  vi.spyOn(sitesApi, 'patchBasic').mockImplementation(async (_token, _id, input) => ({
    ...done, version: input.expected_version + 1, basic: { ...done.basic, ...input.changes },
  }))
  vi.spyOn(sitesApi, 'patchOrigin').mockImplementation(async (_token, _id, input) => ({
    ...done, version: input.expected_version + 1, origin_pool: input.changes,
  }))
})

describe('site CNAME dialog readback through the real edit page', () => {
  it('reads back a desired-domain-only change without replacing the current address', async () => {
    let current = { ...pending, basic: { ...pending.basic, cname_domain: 'cdn.example.com' } }
    vi.mocked(sitesApi.detail).mockImplementation(async () => current)
    const { client } = show()
    await screen.findByRole('heading', { name: 'example.com' })
    await waitFor(() => expect(field()).toHaveTextContent(pending.basic.cname))
    current = { ...current, version: 3, basic: { ...current.basic, cname_domain: 'next.example.com' } }
    await act(async () => { await client.refetchQueries({ queryKey: ['site-cname-state'] }) })
    await waitFor(() => expect(client.getQueriesData<SiteDetail>({ queryKey: ['site-detail'] })[0]?.[1]?.basic.cname_domain).toBe('next.example.com'))
    expect(screen.getByText('正在生成 next.example.com 下的新 CNAME')).toBeInTheDocument()
    expect(field()).toHaveTextContent(pending.basic.cname)
  })

  it('applies the PUT result, polls the pending task and saves basic changes with the new revision', async () => {
    let current = detail
    vi.mocked(sitesApi.detail).mockImplementation(async () => current)
    vi.mocked(siteCnameApi.change).mockImplementation(async () => { current = pending; return pending })
    const { client } = show()
    fireEvent.click(await openCname())
    await waitFor(() => expect(field()).toHaveTextContent(i18n.t('siteCnameRegeneration:cell.pending')), { timeout: 1_500 })
    expect(client.getQueriesData<SiteDetail>({ queryKey: ['site-detail'] })[0]?.[1]?.version).toBe(2)
    expect(siteCnameApi.change).toHaveBeenCalledWith(expect.any(String), detail.id,
      { expected_version: 1, mode: 'random', domain: 'cdn.example.com' }, expect.any(String))
    current = done
    await waitFor(() => expect(field()).toHaveTextContent('new.cdn.example.com'), { timeout: 6_000 })
    expect(field()).not.toHaveTextContent(i18n.t('siteCnameRegeneration:cell.pending'))
    const domain = screen.getByRole('textbox', { name: '域名' })
    fireEvent.change(domain, { target: { value: 'saved.example.com' } })
    fireEvent.blur(domain)
    await waitFor(() => expect(sitesApi.patchBasic).toHaveBeenCalled())
    expect(vi.mocked(sitesApi.patchBasic).mock.calls[0][2]).toMatchObject({ expected_version: 3,
      changes: { domains: ['saved.example.com'], cname: done.basic.cname, cname_state: 'done' } })
  }, 12_000)

  it('preserves unrelated basic and origin drafts when the CNAME response and poll arrive', async () => {
    let current = detail
    vi.mocked(sitesApi.detail).mockImplementation(async () => current)
    vi.mocked(siteCnameApi.change).mockImplementation(async () => { current = pending; return pending })
    show()
    const domain = await screen.findByRole('textbox', { name: '域名' })
    act(() => domain.focus())
    fireEvent.change(domain, { target: { value: '' } })
    const backups = screen.getByRole('textbox', { name: '备用源' })
    fireEvent.change(backups, { target: { value: '192.0.2.99:8080' } })
    fireEvent.click(await openCname())
    await waitFor(() => expect(field()).toHaveTextContent(i18n.t('siteCnameRegeneration:cell.pending')), { timeout: 1_500 })
    expect(domain).toHaveValue('')
    expect(backups).toHaveValue('192.0.2.99:8080')
    current = done
    await waitFor(() => expect(field()).toHaveTextContent('new.cdn.example.com'), { timeout: 6_000 })
    expect(domain).toHaveValue('')
    expect(backups).toHaveValue('192.0.2.99:8080')
    expect(sitesApi.patchBasic).not.toHaveBeenCalled()
    expect(sitesApi.patchOrigin).not.toHaveBeenCalled()
  }, 12_000)

  it('blocks a CNAME write while a basic save is in flight or its outcome is unknown', async () => {
    let reject!: (reason: unknown) => void
    vi.mocked(sitesApi.patchBasic).mockImplementation(() => new Promise((_resolve, rejectPromise) => { reject = rejectPromise }))
    show()
    const domain = await screen.findByRole('textbox', { name: '域名' })
    fireEvent.change(domain, { target: { value: 'saving.example.com' } })
    fireEvent.blur(domain)
    await waitFor(() => expect(sitesApi.patchBasic).toHaveBeenCalledOnce())
    expect(screen.getByRole('button', { name: '更改CNAME' })).toBeDisabled()
    await act(async () => reject(new ApiError('connection lost', 0, 'network_error')))
    await waitFor(() => expect(screen.getByRole('button', { name: '更改CNAME' })).toBeDisabled())
    expect(siteCnameApi.change).not.toHaveBeenCalled()
  })

  it('ignores an older polling snapshot and accepts the current task completion', async () => {
    let current = detail
    vi.mocked(sitesApi.detail).mockImplementation(async () => current)
    vi.mocked(siteCnameApi.change).mockImplementation(async () => { current = pending; return pending })
    const { client } = show()
    fireEvent.click(await openCname())
    await waitFor(() => expect(field()).toHaveTextContent(i18n.t('siteCnameRegeneration:cell.pending')))
    current = { ...done, version: 1, basic: { ...done.basic, cname: 'stale.cdn.example.com' } }
    await act(async () => { await client.refetchQueries({ queryKey: ['site-cname-state'] }) })
    expect(field()).toHaveTextContent(i18n.t('siteCnameRegeneration:cell.pending'))
    expect(field()).not.toHaveTextContent('stale.cdn.example.com')
    expect(client.getQueriesData<SiteDetail>({ queryKey: ['site-detail'] })[0]?.[1]?.version).toBe(2)
    current = done
    await act(async () => { await client.refetchQueries({ queryKey: ['site-cname-state'] }) })
    await waitFor(() => expect(field()).toHaveTextContent(done.basic.cname))
    expect(client.getQueriesData<SiteDetail>({ queryKey: ['site-detail'] })[0]?.[1]?.version).toBe(3)
  })

  it('ignores a response from the old session after the same account signs in again', async () => {
    let resolve!: (saved: SiteDetail) => void
    vi.mocked(siteCnameApi.change).mockImplementation(() => new Promise((resolvePromise) => { resolve = resolvePromise }))
    show()
    fireEvent.click(await openCname())
    await waitFor(() => expect(siteCnameApi.change).toHaveBeenCalledOnce())
    act(() => authenticate())
    await screen.findByRole('heading', { name: 'example.com' })
    await act(async () => resolve(done))
    expect(field()).toHaveTextContent('old.cdn.example.com')
    expect(field()).not.toHaveTextContent('new.cdn.example.com')
  })
})
