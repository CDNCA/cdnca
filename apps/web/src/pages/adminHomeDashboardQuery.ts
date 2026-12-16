// The admin overview's own dashboard read, shared by AdminHomePage and the
// entry: main.tsx starts it as soon as the session is
// restored, so /v1/admin/dashboard runs while the console shell and the page
// chunk download instead of after them. Same key and read as the page, so the
// page picks up the in-flight query.
import type { QueryClient } from '@tanstack/react-query'

import { ApiError, type Principal } from '../api/auth'
import { dashboardApi, type AdminDashboardRange } from '../api/dashboard'
import { rememberAbandonedRequest } from '../api/requestCancellation'
import { useSessionStore } from '../auth/session'
import { businessTimeZone } from '../i18n/formatters'

export type AdminDashboardOwner = readonly ['platform', string, null, string, number]

export const staleAdminDashboardRead = new Error('stale admin dashboard read')
export const defaultAdminDashboardRange: AdminDashboardRange = 'seven_days'
const dashboardStaleTime = 30_000
const dashboardDay = new Intl.DateTimeFormat('en-CA', { timeZone: businessTimeZone })

export function adminDashboardOwner(principal: Principal, sessionEpoch: number): AdminDashboardOwner | null {
  if (
    principal.scope_kind !== 'platform' ||
    !principal.scope_id ||
    principal.tenant_id !== null ||
    !principal.user_id ||
    !sessionEpoch
  ) return null
  return ['platform', principal.scope_id, null, principal.user_id, sessionEpoch]
}

export function currentAdminDashboardAccess(ownerKey: string): string | null {
  const { accessToken, principal, sessionEpoch } = useSessionStore.getState()
  if (!accessToken || !principal || !principal.permissions.includes('platform.admin')) return null
  const owner = adminDashboardOwner(principal, sessionEpoch)
  return owner && JSON.stringify(owner) === ownerKey ? accessToken : null
}

export const adminDashboardQueryPrefix = (owner: AdminDashboardOwner) => ['dashboard', 'admin', ...owner] as const

export function adminDashboardQuery(owner: AdminDashboardOwner, range: AdminDashboardRange, canRead: () => boolean) {
  const ownerKey = JSON.stringify(owner)
  return {
    queryKey: [...adminDashboardQueryPrefix(owner), 'home', range, businessTimeZone] as const,
    queryFn: async ({ signal }: { signal: AbortSignal }) => {
      const token = currentAdminDashboardAccess(ownerKey)
      if (!token) throw staleAdminDashboardRead
      // The chart components handle load failures when they render.
      void import('../components/echartsRuntime').catch(() => undefined)
      try {
        const result = await dashboardApi.admin(token, range, businessTimeZone, signal, { view: 'home' })
        if (!canRead()) throw staleAdminDashboardRead
        return result
      } catch (error) {
        if (signal.aborted && error === signal.reason && error instanceof DOMException && error.name === 'AbortError') {
          rememberAbandonedRequest(error)
        }
        if (!canRead()) throw staleAdminDashboardRead
        throw error
      }
    },
    staleTime: ({ state }: { state: { dataUpdatedAt: number } }) => {
      const now = Date.now()
      return now >= state.dataUpdatedAt && dashboardDay.format(now) === dashboardDay.format(state.dataUpdatedAt) ? dashboardStaleTime : 0
    },
    // A prefetch may already have timed out while the page chunk was loading.
    retryOnMount: ({ state }: { state: { error: unknown; errorUpdatedAt: number } }) =>
      !(state.error instanceof ApiError && state.error.status === 504 && Date.now() - state.errorUpdatedAt < dashboardStaleTime),
  }
}

/** Start the overview's first read when the restored session is a platform administrator. */
export function prefetchAdminDashboard(queryClient: QueryClient) {
  const { principal, sessionEpoch } = useSessionStore.getState()
  if (!principal || !principal.permissions.includes('platform.admin')) return
  const owner = adminDashboardOwner(principal, sessionEpoch)
  if (!owner) return
  const ownerKey = JSON.stringify(owner)
  const options = adminDashboardQuery(owner, defaultAdminDashboardRange, () => Boolean(currentAdminDashboardAccess(ownerKey)))
  if (!queryClient.getQueryState(options.queryKey)) void queryClient.prefetchQuery(options)
}
