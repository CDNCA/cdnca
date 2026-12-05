import { ApiError, networkApiError, responseApiError } from './auth'
import { siteDetail, type SiteDetail } from './sites'

export interface SiteCnameOptions {
  domains: string[]
  allow_custom_label: boolean
  follows_package: false
}

export type SiteCnameChange = { expected_version: number; domain: string } & (
  | { mode: 'random'; label?: never }
  | { mode: 'specified'; label: string }
)

const apiRoot = (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/$/, '')
const labelPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/

function validDomain(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 253 && value.includes('.') && value.split('.').every((label) => labelPattern.test(label))
}

function invalidResponse(): ApiError {
  return new ApiError('Invalid site CNAME response', 502, 'invalid_response')
}

async function request(accessToken: string, id: string, suffix: string, init: RequestInit = {}): Promise<unknown> {
  let response: Response
  try {
    response = await fetch(`${apiRoot}/v1/sites/${encodeURIComponent(id)}/${suffix}`, {
      ...init, credentials: 'include',
      headers: { Authorization: `Bearer ${accessToken}`, ...init.headers },
    })
  } catch {
    throw networkApiError()
  }
  if (!response.ok) throw await responseApiError(response)
  if (response.status !== 200) throw invalidResponse()
  try {
    return await response.json()
  } catch {
    throw invalidResponse()
  }
}

export const siteCnameApi = {
  async options(accessToken: string, id: string): Promise<SiteCnameOptions> {
    const value = await request(accessToken, id, 'cname-options')
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw invalidResponse()
    const body = value as SiteCnameOptions
    if (!Array.isArray(body.domains) || !body.domains.every(validDomain) ||
      new Set(body.domains).size !== body.domains.length || typeof body.allow_custom_label !== 'boolean' ||
      body.follows_package !== false) throw invalidResponse()
    return body
  },
  async change(accessToken: string, id: string, input: SiteCnameChange, key: string): Promise<SiteDetail> {
    if (!Number.isSafeInteger(input.expected_version) || input.expected_version < 1 || !validDomain(input.domain) || !key ||
      (input.mode !== 'random' && input.mode !== 'specified') ||
      (input.mode === 'specified' ? typeof input.label !== 'string' || !labelPattern.test(input.label) : input.label !== undefined)) {
      throw new ApiError('Invalid site CNAME change', 422, 'validation_error')
    }
    const saved = siteDetail(await request(accessToken, id, 'cname', {
      method: 'PUT', headers: { 'Content-Type': 'application/json', 'Idempotency-Key': key }, body: JSON.stringify(input),
    }))
    if (saved.id !== id || saved.version !== input.expected_version + 1) throw invalidResponse()
    return saved
  },
}
