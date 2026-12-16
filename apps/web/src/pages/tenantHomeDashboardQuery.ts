import type { QueryClient } from '@tanstack/react-query'

import { ApiError, type Principal } from '../api/auth'
import { dashboardApi, type TenantDashboardRange } from '../api/dashboard'
import { rememberAbandonedRequest } from '../api/requestCancellation'
import { useSessionStore } from '../auth/session'
import { businessTimeZone } from '../i18n/formatters'

const requiredDashboardPermissions = [
  'sites.read',
  'certificates.read',
  'billing.account.read',
  'package_subscriptions.read',
  'traffic_packages.read',
  'announcements.read',
  'jobs.read',
] as const

export type TenantDashboardOwner = readonly ['tenant', string, string, string, number]
const staleTenantDashboardRead = new Error('stale tenant dashboard read')

export function tenantDashboardOwner(principal: Principal, sessionEpoch: number): TenantDashboardOwner | null {
  if (
    principal.scope_kind !== 'tenant' ||
    !principal.scope_id ||
    !principal.tenant_id ||
    !principal.user_id ||
    !sessionEpoch ||
    !requiredDashboardPermissions.every((permission) => principal.permissions.includes(permission))
  ) return null
  return ['tenant', principal.scope_id, principal.tenant_id, principal.user_id, sessionEpoch]
}

export function currentTenantDashboardAccess(ownerKey: string): string | null {
  const { accessToken, principal, sessionEpoch, status } = useSessionStore.getState()
  if (status !== 'authenticated' || !accessToken || !principal) return null
  const owner = tenantDashboardOwner(principal, sessionEpoch)
  return owner && JSON.stringify(owner) === ownerKey ? accessToken : null
}

const mountWindow = 30_000
const dashboardDay = new Intl.DateTimeFormat('en-CA', { timeZone: businessTimeZone })
export const defaultTenantRange: TenantDashboardRange = 'today'

export function tenantDashboardQuery(owner: TenantDashboardOwner, range: TenantDashboardRange) {
  const ownerKey = JSON.stringify(owner)
  return {
    queryKey: ['dashboard', ...owner, range, businessTimeZone, {}] as const,
    queryFn: async ({ signal }: { signal: AbortSignal }) => {
      const token = currentTenantDashboardAccess(ownerKey)
      if (!token || signal.aborted) throw staleTenantDashboardRead
      try {
        const data = await dashboardApi.tenant(token, range, businessTimeZone, signal)
        if (signal.aborted || !currentTenantDashboardAccess(ownerKey)) throw staleTenantDashboardRead
        return data
      } catch (error) {
        if (signal.aborted && error === signal.reason && error instanceof DOMException && error.name === 'AbortError') {
          rememberAbandonedRequest(error)
        }
        if (!currentTenantDashboardAccess(ownerKey)) throw staleTenantDashboardRead
        throw error
      }
    },
    // Only the initial mount shares a recent read. Changing range still revalidates immediately.
    refetchOnMount: ({ state }: { state: { dataUpdatedAt: number; isInvalidated: boolean } }) => {
      const now = Date.now()
      return state.isInvalidated || now < state.dataUpdatedAt || now - state.dataUpdatedAt >= mountWindow ||
        dashboardDay.format(now) !== dashboardDay.format(state.dataUpdatedAt)
    },
    retryOnMount: ({ state }: { state: { error: unknown; errorUpdatedAt: number } }) =>
      !(state.error instanceof ApiError && Date.now() - state.errorUpdatedAt < mountWindow),
  }
}

export function prefetchTenantDashboard(queryClient: QueryClient) {
  const { principal, sessionEpoch, accessToken, status } = useSessionStore.getState()
  if (status !== 'authenticated' || !accessToken || !principal) return
  const owner = tenantDashboardOwner(principal, sessionEpoch)
  if (!owner) return
  const options = tenantDashboardQuery(owner, defaultTenantRange)
  if (!queryClient.getQueryState(options.queryKey)) void queryClient.prefetchQuery(options)
  void import('./UserHomePage').catch(() => undefined)
  void import('../components/echartsRuntime').catch(() => undefined)
}
