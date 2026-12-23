import { afterEach, expect, it, vi } from 'vitest'

// Exercise the actual entry point without mounting the application or starting a session.
vi.mock('../App', () => ({ AppRoutes: () => null }))
vi.mock('react-dom/client', () => ({ createRoot: () => ({ render: vi.fn() }) }))

afterEach(() => {
  window.history.replaceState(null, '', '/')
  vi.resetModules()
})

it.each([
  ['/', '/dashboard/'],
  ['/?to=%2F%2Fexample.com&x=1&x=2#//example.com', '/dashboard/?to=%2F%2Fexample.com&x=1&x=2#//example.com'],
  ['/dashboard/', '/dashboard/'],
  ['/dashboard/node/list?page=2#row', '/dashboard/node/list?page=2#row'],
  ['/status/', '/status/'],
  ['/assets/example.js', '/assets/example.js'],
])('starts the console at %s without adding a history entry', async (path, expected) => {
  const state = { idx: 7, usr: { from: 'bookmark' } }
  window.history.replaceState(state, '', path)
  const { length } = window.history
  const { origin } = window.location
  await import('../main')
  expect(window.location.href).toBe(origin + expected)
  expect(window.history.length).toBe(length)
  expect(window.history.state).toEqual(state)
})
