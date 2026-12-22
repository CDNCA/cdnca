import { validGatewayAddress } from '../api/nodeGatewayAddress'
import type { NodeInstallGateway } from '../api/nodes'

// An omitted Gateway in a successful command uses the published defaults.
export type CommandGateway = NodeInstallGateway | 'pending' | 'unavailable' | undefined

// The installer consumes an exact host:port, unlike a hand-edited form.
const serverNamePattern = /^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$/
const tunnelHostPattern = /^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/
const endpointListPattern = /^[-A-Za-z0-9.:[\]| ]*$/
const defaultKeys = new Set([
  'upgrade_trust_sha256', 'gateway_enrollment_address', 'gateway_address', 'gateway_server_name', 'gateway_transport',
  'gateway_tunnel_host', 'gateway_endpoints', 'download_fallback_origin',
])

export function installAddress(value: unknown): value is string {
  return typeof value === 'string' && value === value.trim() && validGatewayAddress(value)
}

export function installServerName(value: unknown): value is string {
  return typeof value === 'string' && serverNamePattern.test(value)
}

export function managementHttpsPort(origin: string): number | null {
  try {
    const url = new URL(origin)
    if (url.protocol !== 'https:' || url.username || url.password || url.pathname !== '/' || url.search || url.hash) return null
    const port = url.port ? Number(url.port) : 443
    return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null
  } catch {
    return null
  }
}

export interface InstallEndpoint { address: string; serverName: string; transport: 'grpc' | 'ws'; tunnelHost?: string }

async function readPublishedFile(path: string, limit: number, signal: AbortSignal) {
  const response = await fetch(`/downloads/${path}`, {
    signal, cache: 'no-store', credentials: 'omit', mode: 'same-origin', redirect: 'error',
  })
  if (!response.ok || !response.body) {
    await response.body?.cancel().catch(() => undefined)
    throw new Error('install data unavailable')
  }
  const reader = response.body.getReader()
  const bytes = new Uint8Array(limit)
  let size = 0
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) return bytes.subarray(0, size)
      if (size + value.length > limit) throw new Error('install data too large')
      bytes.set(value, size)
      size += value.length
    }
  } finally { void reader.cancel().catch(() => undefined) }
}

export async function readInstallNetwork(pin: string, signal: AbortSignal) {
  const controller = new AbortController()
  const abort = () => controller.abort(signal.reason)
  if (signal.aborted) abort()
  else signal.addEventListener('abort', abort, { once: true })
  try {
    const [defaults, trust] = await Promise.all([
      readPublishedFile('node-install-defaults', 4096, controller.signal),
      readPublishedFile('edge-agent/upgrade-trust.json', 65536, controller.signal),
    ])
    return parseInstallNetwork(defaults, trust, pin)
  } catch (error) {
    controller.abort()
    throw error
  } finally { signal.removeEventListener('abort', abort) }
}

async function parseInstallNetwork(defaults: Uint8Array, trust: Uint8Array, pin: string) {
  const decoder = new TextDecoder('utf-8', { fatal: true })
  const values = new Map<string, string>()
  for (const line of decoder.decode(defaults).split('\n')) {
    if (!line || line.startsWith('#')) continue
    const [key, value, ...extra] = line.split('=')
    if (!defaultKeys.has(key) || !value || extra.length || values.has(key)) throw new Error('ambiguous install defaults')
    if ((key === 'gateway_enrollment_address' || key === 'gateway_address') && !installAddress(value) ||
        key === 'gateway_server_name' && !installServerName(value) ||
        key === 'gateway_transport' && !['grpc', 'ws'].includes(value) ||
        key === 'gateway_tunnel_host' && !tunnelHostPattern.test(value) ||
        key === 'gateway_endpoints' && (value.length > 2048 || !endpointListPattern.test(value)) ||
        key === 'download_fallback_origin' && !/^https:\/\/[^/?#@\s]+$/.test(value) ||
        key === 'upgrade_trust_sha256' && !/^[0-9a-f]{64}$/.test(value)) throw new Error('invalid install defaults')
    values.set(key, value)
  }
  const enrollment = values.get('gateway_enrollment_address')
  const channel = values.get('gateway_address')
  const serverName = values.get('gateway_server_name')
  const transport = values.get('gateway_transport') ?? 'grpc'
  if (!installAddress(enrollment) || !installAddress(channel) || !installServerName(serverName) ||
      values.get('upgrade_trust_sha256') !== pin) throw new Error('invalid install defaults')
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(trust).buffer))
  if (Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('') !== pin) throw new Error('install pin mismatch')
  const document = JSON.parse(decoder.decode(trust))
  const port = document?.download?.port
  if (document?.schema !== 'cdnca.edge-upgrade-trust/v1' || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('invalid upgrade download port')
  }
  const endpoints = parseEndpoints(values.get('gateway_endpoints') ?? '')
  if (!endpoints || transport !== 'ws' && values.has('gateway_tunnel_host')) {
    throw new Error('invalid Gateway fallback entries')
  }
  return {
    enrollment, channel, serverName, transport,
    enrollmentPort: Number(enrollment.slice(enrollment.lastIndexOf(':') + 1)),
    channelPort: Number(channel.slice(channel.lastIndexOf(':') + 1)),
    download: Number(port), endpoints,
  }
}

function parseEndpoints(value: string): InstallEndpoint[] | null {
  if (!value) return []
  const parts = value.split(' ')
  if (parts.length > 8 || parts.some((part) => !part)) return null
  const endpoints: InstallEndpoint[] = []
  for (const part of parts) {
    const [endpoint, serverName, transport = 'grpc', tunnelHost = '', ...extra] = part.split('|')
    if (!installAddress(endpoint) || !installServerName(serverName) || !['grpc', 'ws'].includes(transport) ||
        extra.length || (tunnelHost && (transport !== 'ws' || !tunnelHostPattern.test(tunnelHost)))) return null
    endpoints.push({ address: endpoint, serverName, transport: transport as InstallEndpoint['transport'], ...(tunnelHost ? { tunnelHost } : {}) })
  }
  return endpoints
}
