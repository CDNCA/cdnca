import { beforeEach, describe, expect, it, vi } from 'vitest'
import { siteCnameApi, type SiteCnameChange } from './siteCname'
import type { SiteDetail } from './sites'

const id = '66666666-6666-4666-8666-666666666666'
const changed: SiteDetail = {
  id, version: 4, owner: null, created_at: '2026-12-06T00:00:00Z', updated_at: '2026-12-06T00:00:00Z',
  lock: { locked: false, reason: null, locked_at: null, operator: null },
  listener_state: { ipv6_desired_enabled: false, ipv6_runtime_state: 'disabled' },
  basic: { package_id: null, package_name: null, group_id: null, group_name: null, domains: ['example.com'],
    http_enabled: true, http_listen_ports: ['80'], https_listen_ports: ['443'], ipv6_enabled: false, tls_protocols: ['TLSv1.2', 'TLSv1.3'],
    origins: ['192.0.2.1'], cname: 'old.cdn.example.com', cname_state: 'pending', https_enabled: false,
    enabled: true, status: 'active', sync_status: 'synced', is_default: false },
  origin_pool: { origins: [{ host: '192.0.2.1', port: 80, weight: 1, enabled: true }], balance_method: 'round_robin',
    failover_tries: 1, connect_timeout_ms: 3000, read_timeout_ms: 30000, failback_mode: 'auto' },
}
const options = { domains: ['cdn.example.com'], allow_custom_label: true, follows_package: false as const }
const response = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

beforeEach(() => { vi.spyOn(globalThis, 'fetch').mockResolvedValue(response(options)) })

describe('site CNAME API', () => {
  it('reads site-authorized candidates with credentials', async () => {
    await expect(siteCnameApi.options('token', id)).resolves.toEqual(options)
    expect(fetch).toHaveBeenCalledWith(`/v1/sites/${id}/cname-options`, expect.objectContaining({
      credentials: 'include', headers: { Authorization: 'Bearer token' },
    }))
  })
  it.each([
    { ...options, domains: ['old.example.com', 'old.example.com'] },
    { ...options, domains: ['https://example.com'] },
    { ...options, domains: ['retired example.com'] },
    { ...options, domains: ['UPPER.example.com'] },
    { ...options, follows_package: true },
    { ...options, allow_custom_label: undefined }, { ...options, follows_package: 'false' },
  ])('rejects invalid option responses %#', async (body) => {
    vi.mocked(fetch).mockResolvedValue(response(body))
    await expect(siteCnameApi.options('token', id)).rejects.toMatchObject({ code: 'invalid_response' })
  })
  it('sends one atomic replacement and preserves the exact idempotency key', async () => {
    vi.mocked(fetch).mockImplementation(async () => response(changed))
    const input = { expected_version: 3, mode: 'specified' as const, domain: 'cdn.example.com', label: 'shop' }
    await expect(siteCnameApi.change('token', id, input, 'same-request')).resolves.toEqual(changed)
    await siteCnameApi.change('token', id, input, 'same-request')
    const calls = vi.mocked(fetch).mock.calls
    expect(calls[0]).toEqual(calls[1])
    expect(calls[0]).toEqual([`/v1/sites/${id}/cname`, expect.objectContaining({ method: 'PUT', credentials: 'include',
      body: JSON.stringify(input), headers: expect.objectContaining({ 'Idempotency-Key': 'same-request' }) })])
  })
  it.each([
    { expected_version: 3, mode: 'random', domain: 'cdn.example.com', label: 'unexpected' },
    { expected_version: 3, mode: 'specified', domain: 'cdn.example.com', label: '-shop' },
    { expected_version: 3, mode: 'specified', domain: 'cdn.example.com', label: 'x'.repeat(64) },
    { expected_version: 3, mode: 'specified', domain: 'cdn.example.com', label: 123 },
    { expected_version: 0, mode: 'random', domain: 'cdn.example.com' },
  ])('refuses malformed changes before sending %#', async (input) => {
    await expect(siteCnameApi.change('token', id, input as SiteCnameChange, 'key')).rejects.toMatchObject({ code: 'validation_error' })
    expect(fetch).not.toHaveBeenCalled()
  })
  it.each([{ ...changed, id: 'another-site' }, { ...changed, version: 3 }, { ...changed, basic: undefined }])('rejects wrong-site, stale or malformed write receipts %#', async (body) => {
    vi.mocked(fetch).mockResolvedValue(response(body))
    await expect(siteCnameApi.change('token', id, { expected_version: 3, mode: 'random', domain: 'cdn.example.com' }, 'key'))
      .rejects.toMatchObject({ code: 'invalid_response' })
  })
  it('maps network, unreadable response and permission failure to stable codes', async () => {
    vi.mocked(fetch).mockRejectedValueOnce(new TypeError('private transport'))
    await expect(siteCnameApi.options('token', id)).rejects.toMatchObject({ code: 'network_error' })
    vi.mocked(fetch).mockResolvedValueOnce(new Response('not JSON'))
    await expect(siteCnameApi.options('token', id)).rejects.toMatchObject({ code: 'invalid_response' })
    vi.mocked(fetch).mockResolvedValueOnce(response(options, 202))
    await expect(siteCnameApi.options('token', id)).rejects.toMatchObject({ code: 'invalid_response' })
    vi.mocked(fetch).mockResolvedValueOnce(response({ error: { code: 'permission_denied', message: 'private' } }, 403))
    await expect(siteCnameApi.options('token', id)).rejects.toMatchObject({ code: 'permission_denied', status: 403 })
  })
})
