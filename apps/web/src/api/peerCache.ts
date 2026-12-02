import { ApiError, networkApiError, responseApiError } from './auth'
import type { NodeSchedulingScope } from './nodeScheduling'

// 线路组节点共享缓存（ADR 0035，GET/PUT /v1/node-line-groups/{id}/peer-cache）。
// 开启后线路组内节点共享缓存：本机未命中的可缓存请求先向组内持有该缓存键的节点取。

export interface PeerCacheSettings {
  enabled: boolean
  connect_timeout_ms: number
}

export const peerCacheDefaults: PeerCacheSettings = { enabled: false, connect_timeout_ms: 300 }

const apiRoot = (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/$/, '')

function randomID(): string {
  return globalThis.crypto?.randomUUID?.() ?? `${Date.now()}-${Math.random().toString(16).slice(2)}`
}

function path(groupID: string, scope: NodeSchedulingScope): string {
  const params = new URLSearchParams()
  if (scope.kind === 'platform') params.set('target_scope_id', scope.targetScopeId)
  const text = params.toString()
  return `/v1/node-line-groups/${encodeURIComponent(groupID)}/peer-cache${text ? `?${text}` : ''}`
}

function validate(value: unknown): PeerCacheSettings {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new ApiError('Invalid API response', 200, 'invalid_response')
  }
  const record = value as Record<string, unknown>
  if (typeof record.enabled !== 'boolean' || typeof record.connect_timeout_ms !== 'number') {
    throw new ApiError('Invalid API response', 200, 'invalid_response')
  }
  return { enabled: record.enabled, connect_timeout_ms: record.connect_timeout_ms }
}

async function request(accessToken: string, url: string, action: string, init: RequestInit = {}): Promise<PeerCacheSettings> {
  let response: Response
  try {
    response = await fetch(`${apiRoot}${url}`, {
      ...init,
      credentials: 'include',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'X-Request-ID': `peer-cache-${action}-${randomID()}`,
        ...(init.body ? { 'Content-Type': 'application/json' } : {}),
        ...init.headers,
      },
    })
  } catch {
    throw networkApiError()
  }
  if (!response.ok) throw await responseApiError(response)
  let body: unknown
  try {
    body = await response.json()
  } catch {
    throw new ApiError('Invalid API response', response.status, 'invalid_response')
  }
  return validate(body)
}

export const peerCacheApi = {
  get: (accessToken: string, scope: NodeSchedulingScope, groupID: string) =>
    request(accessToken, path(groupID, scope), 'get'),
  put: (accessToken: string, scope: NodeSchedulingScope, groupID: string, settings: PeerCacheSettings) =>
    request(accessToken, path(groupID, scope), 'put', {
      method: 'PUT',
      headers: { 'Idempotency-Key': randomID() },
      body: JSON.stringify(settings),
    }),
}
