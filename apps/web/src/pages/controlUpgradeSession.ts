import type { useSessionStore } from '../auth/session'

export const sessionOwner = (session: ReturnType<typeof useSessionStore.getState>) => JSON.stringify([
  session.sessionEpoch, session.status, session.principal?.scope_kind, session.principal?.scope_id,
  session.principal?.tenant_id, session.principal?.user_id, [...session.principal?.permissions ?? []].sort(),
])
