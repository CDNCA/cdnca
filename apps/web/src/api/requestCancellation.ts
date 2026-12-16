// A fetch wrapper can leave a second promise rejected with the same reason.
// Only suppress that exact, already handled cancellation, never an unrelated abort.
const abandonedReasons = new WeakSet<DOMException>()
let listening = false

export function rememberAbandonedRequest(reason: DOMException) {
  abandonedReasons.add(reason)
  if (listening || typeof window === 'undefined') return
  listening = true
  window.addEventListener('unhandledrejection', (event) => {
    if (abandonedReasons.has(event.reason)) event.preventDefault()
  })
}
