import { ApiError, networkApiError, responseApiError } from './auth'

// 内容封禁: control-api internal/contentblockhttp. Tenants use
// /v1/content-blocks (their own websites), platform administrators
// /v1/admin/content-blocks (any website, and platform-wide URLs).
const apiRoot = (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/$/, '')

export const contentBlockReadPermission = 'security_policies.read'
export const contentBlockManagePermission = 'security_policies.manage'

export type ContentBlockMatch = 'url' | 'url_prefix' | 'path' | 'path_prefix'
export type ContentBlockType = '' | 'image' | 'video' | 'audio'
export type ContentBlockStatus = 'active' | 'lifted'

export interface ContentBlock {
  id: string
  site_id: string | null
  site_domain?: string
  match: ContentBlockMatch
  host: string
  path: string
  resource_type: ContentBlockType
  reason: string
  status: ContentBlockStatus
  platform: boolean
  created_by: string
  created_at: string
  lifted_by?: string
  lifted_at?: string | null
  lift_reason?: string
  updated_at: string
  republished_sites?: number
  read_only: boolean
}

export interface ContentBlockInput {
  site_id: string | null
  match: ContentBlockMatch
  target: string
  resource_type: ContentBlockType
  reason: string
}

export interface ContentBlockList { items: ContentBlock[]; total: number }
// importBatchSize: items per import request (the server accepts up to 5000).
export const importBatchSize = 500

export interface ContentBlockImportResult { created: ContentBlock[]; refused: { index: number; code: string }[] }

export interface ContentBlockQuery {
  siteId?: string
  global?: boolean
  status?: ContentBlockStatus | ''
  q?: string
  limit: number
  offset: number
}

type Method = 'GET' | 'POST' | 'DELETE'

async function call<T>(token: string, method: Method, path: string, body?: unknown): Promise<T> {
  if (!token) throw new ApiError('Not signed in', 401, 'unauthenticated')
  let response: Response
  try {
    response = await fetch(`${apiRoot}${path}`, {
      method,
      credentials: 'include',
      headers: {
        Authorization: `Bearer ${token}`,
        'X-Request-ID': `content-block-${crypto.randomUUID()}`,
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    })
  } catch {
    throw networkApiError()
  }
  if (!response.ok) throw await responseApiError(response)
  if (response.status === 204) return undefined as T
  try {
    return await response.json() as T
  } catch {
    throw new ApiError('Invalid response', 502, 'response_invalid')
  }
}

function base(admin: boolean): string {
  return admin ? '/v1/admin/content-blocks' : '/v1/content-blocks'
}

export const contentBlocksApi = {
  list: (token: string, admin: boolean, query: ContentBlockQuery) => {
    const params = new URLSearchParams({ limit: String(query.limit), offset: String(query.offset) })
    if (query.siteId) params.set('site_id', query.siteId)
    if (query.global && admin) params.set('scope', 'global')
    if (query.status) params.set('status', query.status)
    if (query.q?.trim()) params.set('q', query.q.trim())
    return call<ContentBlockList>(token, 'GET', `${base(admin)}?${params.toString()}`)
  },
  create: (token: string, admin: boolean, input: ContentBlockInput) =>
    call<ContentBlock>(token, 'POST', base(admin), input),
  importItems: (token: string, admin: boolean, items: ContentBlockInput[]) =>
    call<ContentBlockImportResult>(token, 'POST', `${base(admin)}/import`, { items }),
  // importAll sends items in batches of importBatchSize, one after another, and
  // merges the results; refused indexes stay 1-based positions in items.
  importAll: async (token: string, admin: boolean, items: ContentBlockInput[],
    onProgress?: (done: number, total: number) => void): Promise<ContentBlockImportResult> => {
    const merged: ContentBlockImportResult = { created: [], refused: [] }
    for (let start = 0; start < items.length; start += importBatchSize) {
      const batch = items.slice(start, start + importBatchSize)
      const result = await call<ContentBlockImportResult>(token, 'POST', `${base(admin)}/import`, { items: batch })
      merged.created.push(...result.created)
      merged.refused.push(...result.refused.map((line) => ({ ...line, index: line.index + start })))
      onProgress?.(start + batch.length, items.length)
    }
    return merged
  },
  lift: (token: string, admin: boolean, id: string, reason: string) =>
    call<ContentBlock>(token, 'POST', `${base(admin)}/${encodeURIComponent(id)}/lift`, { reason }),
  remove: (token: string, admin: boolean, id: string) =>
    call<void>(token, 'DELETE', `${base(admin)}/${encodeURIComponent(id)}`),
}

// parseImportLines: one item per line, "target[,type[,reason]]" ("#"
// comments); match follows the target (a URL with "*" at the end or a path
// ending in "/" is a prefix). Lines without a reason take defaultReason.
export function parseImportLines(text: string, siteId: string | null, defaultReason: string): ContentBlockInput[] {
  const result: ContentBlockInput[] = []
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim()
    if (!line || line.startsWith('#')) continue
    const [rawTarget, rawType = '', ...rest] = line.split(',')
    let target = rawTarget.trim()
    const prefix = target.endsWith('*') || target.endsWith('/')
    if (target.endsWith('*')) target = target.slice(0, -1)
    const url = !target.startsWith('/')
    const type = rawType.trim().toLowerCase()
    result.push({
      site_id: siteId,
      match: url ? (prefix ? 'url_prefix' : 'url') : (prefix ? 'path_prefix' : 'path'),
      target,
      resource_type: (['image', 'video', 'audio'].includes(type) ? type : '') as ContentBlockType,
      reason: rest.join(',').trim() || defaultReason,
    })
  }
  return result
}
