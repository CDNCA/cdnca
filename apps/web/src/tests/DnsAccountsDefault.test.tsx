import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, vi } from 'vitest'

import { useSessionStore } from '../auth/session'
import NodeDnsPage from '../pages/NodeDnsPage'
import { authResponse, principal } from '../test/fixtures'
import { renderWithProviders } from '../test/render'

afterEach(() => vi.restoreAllMocks())

it('sets a saved DNS account as default and reads its configuration without requesting credentials again', async () => {
  const actor = principal({ scope_kind: 'platform', scope_id: '11111111-1111-4111-8111-111111111111',
    tenant_id: undefined, permissions: ['dns.read', 'dns.manage'] })
  useSessionStore.getState().setSession(authResponse(actor), actor)
  const at = '2026-12-05T00:00:00Z'
  const accounts = [
    { id: '00000000-0000-0000-0000-000000000000', display_id: 0, name: 'Cloudflare 主账号', provider_type: 'cloudflare',
      identifiers: {}, secret_saved: true, is_default: true, zones: 1, version: 4, created_at: at, updated_at: at },
    { id: '00000000-0000-4000-8000-000000000002', display_id: 2, name: 'DNSPod 主账号', provider_type: 'dnspod_cn',
      identifiers: { dp_id: '123' }, secret_saved: true, is_default: false, zones: 1, version: 2, created_at: at, updated_at: at },
  ]
  let chosen = accounts[0]
  const config = () => ({ account_id: chosen.id, provider_type: chosen.provider_type, identifiers: chosen.identifiers,
    secret_saved: true, ttl: 600, ip_weight: false, weight_supported: false, version: 5, sync: { tenants: 1 }, last_error: null })
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const path = new URL(String(input), 'https://test.invalid').pathname
    const json = (body: unknown) => new Response(JSON.stringify(body), { headers: { 'Content-Type': 'application/json' } })
    if (path === '/v1/dns/platform-config') return json(config())
    if (path === '/v1/dns/platform-accounts') return json({ items: accounts })
    if (path === `/v1/dns/platform-accounts/${accounts[1].id}` && init?.method === 'PATCH') {
      expect(JSON.parse(String(init.body))).toEqual({ is_default: true })
      expect(new Headers(init.headers).get('If-Match')).toBe('"2"')
      chosen = accounts[1]
      accounts[0].is_default = false
      accounts[1].is_default = true
      return json(config())
    }
    return json({ items: [], total: 0 })
  })
  renderWithProviders(<NodeDnsPage />, ['/node/dns'])
  const user = userEvent.setup()
  const row = (await screen.findByText('DNSPod 主账号')).closest('tr')!
  await user.type(screen.getByLabelText('API Token'), 'unsaved-token')
  await user.click(within(row).getByRole('button', { name: '将 DNSPod 主账号 设为默认' }))
  await waitFor(() => expect(within(screen.getByText('DNSPod 主账号').closest('tr')!).getByText('默认')).toBeInTheDocument())
  expect(await screen.findByRole('textbox', { name: 'ID' })).toHaveValue('123')
  expect(screen.getByLabelText('Token')).toHaveValue('')
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  expect(fetchMock.mock.calls.filter(([, init]) => init?.method === 'PATCH')).toHaveLength(1)
})
