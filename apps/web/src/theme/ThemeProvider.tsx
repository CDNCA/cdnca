import { useEffect, useLayoutEffect, useMemo, useState, type ReactNode } from 'react'
import { CdncaProvider, darkSeedsFromCSSVariables, type CdncaProviderProps } from '@cdnca/ui'

import { themeApi, themeStylesheetPath, type ThemeBrandAssets, type ThemeDocument, type ThemeScope } from '../api/theme'
import { publicBrandAssetUpdatedEvent } from '../components/PublicBrandAssetImage'
import { roleForPrincipal, useSessionStore } from '../auth/session'
import { defaultThemeLayout, ThemeRuntimeContext, themeChangedEvent } from './runtime'

const stylesheetID = 'cdnca-theme-stylesheet'

// ThemeProvider loads the caller's theme (GET /v1/theme/current, then its
// immutable theme.<sha>.json and theme.<sha>.css, all same-origin) and feeds
// the tokens to the shared CdncaProvider, so a white-label theme overrides the
// common cdnca look. Until it loads, or if it fails, the default tokens apply. A theme is data: no script, no inline style, no CSP change.
// The theme follows the session (PA-26): a tenant user sees the tenant's own
// theme, the sign-in page the theme of the tenant its hostname is bound to,
// so it reloads whenever the signed-in scope changes.
export function ThemeProvider({ children, ...config }: Omit<CdncaProviderProps, 'tokens'> & { children: ReactNode }) {
  const epoch = useSessionStore((state) => state.sessionEpoch)
  const [active, setActive] = useState<{
    epoch: number; document: ThemeDocument; scope: ThemeScope; brandAssets: ThemeBrandAssets
  }>()
  const [readyEpoch, setReadyEpoch] = useState<number>()
  const pending = readyEpoch !== epoch
  const currentTheme = active?.epoch === epoch ? active : undefined
  const document = currentTheme?.document ?? null
  // admin / user from the session, public on the sign-in pages: a theme's
  // tokens_by_role block and the console-only rules key off it.
  const role = useSessionStore((state) => (state.principal ? roleForPrincipal(state.principal) : 'public'))

  // A new identity must not inherit the previous account's stylesheet, even for one paint.
  useLayoutEffect(() => () => {
    window.document.getElementById(stylesheetID)?.remove()
    delete window.document.documentElement.dataset.cdncaTheme
  }, [epoch])

  useEffect(() => {
    const ready = () => setReadyEpoch(epoch)
    let cancelled = false
    const pendingStylesheets = new Set<HTMLLinkElement>()
    // Each load takes a generation; only the newest one may apply. A theme change event starts a new read while an
    // older one may still be in flight, and the older answer must not overwrite the newer theme.
    let generation = 0
    const load = async () => {
      const mine = ++generation
      const stale = () => cancelled || mine !== generation
      let preload: HTMLLinkElement | null = null
      let waitingForCSS = false
      try {
        const current = await themeApi.current(useSessionStore.getState().accessToken)
        if (stale()) return
        const path = themeStylesheetPath(current)
        const documentRequest = themeApi.document(current)
        const existing = window.document.getElementById(stylesheetID)
        if (path && (existing?.getAttribute('href') !== path || existing.dataset.failed)) {
          preload = preloadStylesheet(path)
          pendingStylesheets.add(preload)
        }
        const loaded = await documentRequest
        if (stale() || loaded.package_sha256 !== current.package_sha256 || loaded.id !== current.theme_id || loaded.version !== current.version) return
        const link = applyStylesheet(path, loaded.package_sha256, preload)
        if (link && !link.sheet && !link.dataset.failed) {
          waitingForCSS = true
          const settle = () => { if (!stale()) ready() }
          link.onload = settle
          link.onerror = () => { link.dataset.failed = 'true'; settle() }
        }
        if (preload) pendingStylesheets.delete(preload)
        preload = null
        setActive({ epoch, document: loaded, scope: current.scope, brandAssets: current.brand_assets ?? {} })
      } catch {
        // Keep whatever theme is showing; the default tokens are built in.
      } finally {
        if (!stale() && !waitingForCSS) ready()
        if (preload) {
          preload.remove()
          pendingStylesheets.delete(preload)
        }
      }
    }
    void load()
    const reload = () => { void load() }
    window.addEventListener(themeChangedEvent, reload)
    // An upload changes the slot's revision in brand_assets, which the images
    // put in ?v=, so the new file shows at once.
    window.addEventListener(publicBrandAssetUpdatedEvent, reload)
    return () => {
      cancelled = true
      for (const preload of pendingStylesheets) preload.remove()
      pendingStylesheets.clear()
      window.removeEventListener(themeChangedEvent, reload)
      window.removeEventListener(publicBrandAssetUpdatedEvent, reload)
    }
  }, [epoch])

  const shown = document
  const runtime = useMemo(() => ({
    document: shown, layout: shown?.layout ?? defaultThemeLayout, pending,
    scope: currentTheme?.scope ?? 'platform' as const, brandAssets: currentTheme?.brandAssets ?? {},
  }), [shown, pending, currentTheme])
  const look = shown?.layout.look ?? 'classic'
  const motion = shown?.layout.motion ?? 'off'
  const tokens = useMemo(() => {
    if (!document) return undefined
    const overrides = role === 'public' ? undefined : document.antd_tokens_by_role?.[role]
    return overrides ? { ...document.antd_tokens, ...overrides } : document.antd_tokens
  }, [document, role])
  // The theme's *-dark tokens drive antd's dark palette (CSS reads the same variables).
  const darkSeeds = useMemo(() => document ? darkSeedsFromCSSVariables(document.css_variables) : undefined, [document])

  useEffect(() => {
    const root = window.document.documentElement.dataset
    root.cdncaRole = role
    if (shown) {
      root.cdncaThemeId = shown.id
      root.cdncaLook = look
      root.cdncaMotion = motion
    } else {
      delete root.cdncaThemeId
      delete root.cdncaLook
      delete root.cdncaMotion
    }
  }, [shown, look, motion, role])

  return (
    <ThemeRuntimeContext.Provider value={runtime}>
      <CdncaProvider {...config} tokens={tokens} darkSeeds={darkSeeds} look={look === 'tech' ? 'console' : 'classic'}>
        {children}
      </CdncaProvider>
    </ThemeRuntimeContext.Provider>
  )
}

function preloadStylesheet(path: string): HTMLLinkElement {
  const preload = window.document.createElement('link')
  // Keep one stylesheet request. It cannot apply before the document matches.
  preload.rel = 'stylesheet'
  preload.media = 'not all'
  // The CSS request can fail before the document request completes.
  preload.onerror = () => { preload.dataset.failed = 'true' }
  preload.href = path
  window.document.head.append(preload)
  return preload
}

function applyStylesheet(path: string | null, packageSHA256: string, preload: HTMLLinkElement | null) {
  const root = window.document.documentElement
  let link = window.document.getElementById(stylesheetID) as HTMLLinkElement | null
  if (!path) {
    link?.remove()
    preload?.remove()
    delete root.dataset.cdncaTheme
    return
  }
  if (preload) {
    link?.remove()
    preload.id = stylesheetID
    preload.media = 'all'
    link = preload
  }
  root.dataset.cdncaTheme = packageSHA256
  return link
}
