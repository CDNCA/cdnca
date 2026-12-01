import { afterEach, describe, expect, it, vi } from 'vitest'

import { ApiError } from './auth'
import { call } from './market'

function answer(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

async function refusal(body: unknown, status = 400): Promise<ApiError & { refusal?: unknown }> {
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(answer(status, body)))
  try {
    await call('t', '/v1/admin/market/offers')
  } catch (error) {
    return error as ApiError & { refusal?: unknown }
  }
  throw new Error('call resolved')
}

afterEach(() => vi.unstubAllGlobals())

describe('market call errors (ErrorEnvelope)', () => {
  it('reads error.code and error.request_id, and flattens details into the refusal', async () => {
    const error = await refusal({ error: { code: 'invalid', message: 'Bad Request', request_id: 'm-2',
      details: { field: 'limits.domains', reason: 'too_low', upstream: 10 } } })
    expect(error).toMatchObject({ status: 400, code: 'invalid', requestId: 'm-2', field: 'limits.domains', reason: 'too_low' })
    expect(error.refusal).toEqual({ error: 'invalid', field: 'limits.domains', reason: 'too_low', upstream: 10 })
  })

  it('keeps the counts of a supply_in_use refusal where the pages read them', async () => {
    const error = await refusal({ error: { code: 'supply_in_use', message: 'Conflict', request_id: 'r',
      details: { online_available: 0, normal_subscriptions: 2 } } }, 409)
    expect(error.refusal).toEqual({ error: 'supply_in_use', online_available: 0, normal_subscriptions: 2 })
  })

  it('does not take a bare string error for a code', async () => {
    const error = await refusal({ error: 'invalid', field: 'price' })
    expect(error).toMatchObject({ code: 'request_failed', requestId: undefined })
    expect(error.field).toBeUndefined()
  })
})
