import { analyticsLogsApi } from '../api/analyticsLogs'
import { ApiError } from '../api/auth'

const response = {
  data: [{ site_id: '018f0000-0000-7000-8000-000000000020', host: '192.0.2.40', site_domain: 'www.example.test',
    client_ip: '192.0.2.9', rule_id: '018f1000-0000-7000-8000-000000000026', rule_name: '登录限频', ban_count: 2,
    first_banned_at: '2026-11-29T07:00:00Z', last_banned_at: '2026-11-29T08:00:00Z' }],
  truncated: false,
  meta: { from: '2026-11-28T08:00:00Z', to: '2026-11-29T08:00:00Z', timezone: 'UTC', consistency: 'snapshot',
    snapshot_at: '2026-11-29T08:00:00Z', replacement_consistency: 'latest_event_id_at_snapshot', pagination: 'keyset' },
}
const filters = { from: response.meta.from, to: response.meta.to }

describe('CC ban name metadata', () => {
  it('accepts authoritative site and rule names alongside the original evidence', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(JSON.stringify(response), { status: 200 }))
    const page = await analyticsLogsApi.listCCBans('token', 'tenant', filters)
    expect(page.data[0]).toMatchObject({ site_domain: 'www.example.test', rule_name: '登录限频', host: '192.0.2.40' })
  })

  it.each([{ site_domain: 42 }, { rule_name: null }, { site_domain: 'a'.repeat(254) }, { rule_name: 'a'.repeat(129) }, { other: 'field' }])(
    'rejects malformed display metadata %j', async (fields) => {
      vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(JSON.stringify({ ...response, data: [{ ...response.data[0], ...fields }] }), { status: 200 }))
      await expect(analyticsLogsApi.listCCBans('token', 'tenant', filters)).rejects.toBeInstanceOf(ApiError)
    },
  )
})
