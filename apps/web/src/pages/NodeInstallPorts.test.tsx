import { act, screen, within } from '@testing-library/react'
import { renderWithProviders } from '../test/render'
import './NodeListPage.locale'
import NodeInstallPorts from './NodeInstallPorts'
import { managementHttpsPort, readInstallNetwork } from './nodeInstallNetwork'

const defaults = (pin: string, values: Record<string, string> = {}) => new Response(
  `upgrade_trust_sha256=${pin}\ngateway_enrollment_address=gw.example:29402\ngateway_address=gw.example:20407\ngateway_server_name=gw.example\n${Object.entries(values).map(([key, value]) => `${key}=${value}\n`).join('')}`,
)

async function trust(port = 443) {
  const bytes = JSON.stringify({ schema: 'cdnca.edge-upgrade-trust/v1', download: { port } })
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(bytes))
  return { body: bytes, pin: Array.from(new Uint8Array(hash), byte => byte.toString(16).padStart(2, '0')).join('') }
}

function publish(pin: string, port = 443, transport = 'grpc') {
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => String(input).endsWith('/node-install-defaults')
    ? defaults(pin, { gateway_transport: transport })
    : new Response(JSON.stringify({ schema: 'cdnca.edge-upgrade-trust/v1', download: { port } }))))
}

describe('node install port guidance', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    const runtime = window as { __CDNCA_NODE_UPGRADE_TRUST_SHA256__?: string; __CDNCA_CONTROL_CA_SHA256__?: string }
    delete runtime.__CDNCA_NODE_UPGRADE_TRUST_SHA256__
    delete runtime.__CDNCA_CONTROL_CA_SHA256__
  })

  it.each([undefined, '', 'a'.repeat(63), 'F'.repeat(64)])('does not fetch unverified defaults for a missing or invalid pin %s', (pin) => {
    Object.assign(window, { __CDNCA_NODE_UPGRADE_TRUST_SHA256__: pin })
    vi.stubGlobal('fetch', vi.fn())
    renderWithProviders(<NodeInstallPorts />)
    expect(screen.getByText(/无法核对网关和下载端口/)).toBeVisible()
    expect(screen.queryByText(/正在核对主控端口/)).not.toBeInTheDocument()
    expect(fetch).not.toHaveBeenCalled()
  })

  it('reads actual pinned direct endpoints and download port in two bounded same-origin requests', async () => {
    const { pin } = await trust(20443)
    publish(pin, 20443)
    Object.assign(window, { __CDNCA_NODE_UPGRADE_TRUST_SHA256__: pin, __CDNCA_CONTROL_CA_SHA256__: '' })
    const network = vi.fn(async (input: RequestInfo | URL) => String(input).endsWith('/node-install-defaults')
      ? defaults(pin, { gateway_transport: 'grpc' })
      : new Response(JSON.stringify({ schema: 'cdnca.edge-upgrade-trust/v1', download: { port: 20443 } })))
    vi.stubGlobal('fetch', network)
    await expect(readInstallNetwork(pin, new AbortController().signal)).resolves.toMatchObject({ enrollmentPort: 29402, channelPort: 20407, download: 20443 })
    vi.mocked(fetch).mockClear()
    renderWithProviders(<NodeInstallPorts origin="https://control.example:19445" />)
    expect(await screen.findByText(/注册 gw\.example:29402、通道 gw\.example:20407/)).toBeVisible()
    expect(screen.getByText(/主控管理 HTTPS TCP 19445/)).toBeVisible()
    expect(screen.getByText(/升级下载 TCP 20443/)).toBeVisible()
    expect(screen.getByText(/仅允许节点公网出口 IP/)).toBeVisible()
    expect(screen.getAllByText(/192\.0\.2\.10/)).toHaveLength(2)
    expect(fetch).toHaveBeenCalledTimes(2)
    for (const [, options] of vi.mocked(fetch).mock.calls) {
      expect(options).toMatchObject({ cache: 'no-store', credentials: 'omit', mode: 'same-origin', redirect: 'error' })
    }
  })

  it('distinguishes WebSocket delivery and omits direct Gateway source examples', async () => {
    const { pin } = await trust()
    publish(pin, 443, 'ws')
    Object.assign(window, { __CDNCA_NODE_UPGRADE_TRUST_SHA256__: pin, __CDNCA_CONTROL_CA_SHA256__: '' })
    renderWithProviders(<NodeInstallPorts origin="https://control.example" />)
    expect(await screen.findByText(/WebSocket 隧道/)).toBeVisible()
    expect(screen.getByText(/主控管理 HTTPS TCP 443/)).toBeVisible()
    expect(screen.queryByText(/仅允许节点公网出口 IP/)).not.toBeInTheDocument()
  })

  it('includes a published gRPC fallback when the preferred path uses WebSocket', async () => {
    const { pin } = await trust()
    publish(pin, 443, 'ws')
    const fetchMock = vi.mocked(fetch)
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => String(input).endsWith('/node-install-defaults')
      ? new Response(`upgrade_trust_sha256=${pin}\ngateway_enrollment_address=gw.example:443\ngateway_address=gw.example:443\ngateway_server_name=gw.example\ngateway_transport=ws\ngateway_tunnel_host=gw.example\ngateway_endpoints=gw-direct.example:20407|gw.example|grpc\n`)
      : new Response(JSON.stringify({ schema: 'cdnca.edge-upgrade-trust/v1', download: { port: 443 } })))
    Object.assign(window, { __CDNCA_NODE_UPGRADE_TRUST_SHA256__: pin, __CDNCA_CONTROL_CA_SHA256__: '' })
    await expect(readInstallNetwork(pin, new AbortController().signal)).resolves.toMatchObject({
      transport: 'ws', endpoints: [{ address: 'gw-direct.example:20407', transport: 'grpc' }],
    })
    renderWithProviders(<NodeInstallPorts />)
    expect(await screen.findByText(/备用入口 gw-direct\.example:20407 grpc/)).toBeVisible()
    screen.getByText('查看防火墙与云安全组示例').closest('details')!.open = true
    expect(screen.getByText(/TCP 20407（仅直连端口）/)).toBeVisible()
    expect(screen.queryByText(/to any port 443 proto tcp/)).not.toBeInTheDocument()
  })

  it('accepts distinct WebSocket fallbacks and never suggests node-only rules for them', async () => {
    const { pin, body } = await trust()
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => String(input).endsWith('/node-install-defaults')
      ? defaults(pin, { gateway_transport: 'ws', gateway_endpoints: 'backup.example:8443|gw.example|ws|backup.example' })
      : new Response(body)))
    Object.assign(window, { __CDNCA_NODE_UPGRADE_TRUST_SHA256__: pin, __CDNCA_CONTROL_CA_SHA256__: '' })
    renderWithProviders(<NodeInstallPorts />)
    expect(await screen.findByText(/备用入口 backup\.example:8443 ws/)).toBeVisible()
    expect(screen.queryByText(/192\.0\.2\.10/)).not.toBeInTheDocument()
  })

  it('withholds port guidance when the defaults do not match the pinned trust document', async () => {
    const { pin } = await trust()
    publish(pin)
    Object.assign(window, { __CDNCA_NODE_UPGRADE_TRUST_SHA256__: pin, __CDNCA_CONTROL_CA_SHA256__: '' })
    const fetchMock = vi.mocked(fetch)
    fetchMock.mockImplementationOnce(async (input: RequestInfo | URL) => String(input).endsWith('/node-install-defaults')
      ? defaults('ab'.repeat(32), { gateway_transport: 'grpc' })
      : new Response(JSON.stringify({ schema: 'cdnca.edge-upgrade-trust/v1', download: { port: 443 } })))
    renderWithProviders(<NodeInstallPorts origin="https://control.example:19445" />)
    expect(await screen.findByText(/无法核对网关和下载端口/)).toBeVisible()
    expect(screen.getByText(/主控管理 HTTPS TCP 19445/)).toBeVisible()
    expect(screen.queryByText(/gw\.example:29402/)).not.toBeInTheDocument()
  })

  it.each([{ address: 'other.example:20407' }, { enrollment_address: 'other.example:29402' }, { server_name: 'other.example' }])(
    'withholds all Gateway guidance for a conflicting command entry %o even with direct fallbacks', async (conflict) => {
      const { pin, body } = await trust(20443)
      vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => String(input).endsWith('/node-install-defaults')
        ? defaults(pin, { gateway_endpoints: 'backup.example:26443|gw.example|grpc' })
        : new Response(body)))
      Object.assign(window, { __CDNCA_NODE_UPGRADE_TRUST_SHA256__: pin, __CDNCA_CONTROL_CA_SHA256__: '' })
      renderWithProviders(<NodeInstallPorts gateway={{
        enrollment_address: 'gw.example:29402', address: 'gw.example:20407', server_name: 'gw.example', ...conflict,
      }} />)
      expect(await screen.findByText(/无法核对网关和下载端口/)).toBeVisible()
      screen.getByText('查看防火墙与云安全组示例').closest('details')!.open = true
      expect(screen.queryByText(/29402|20407|20443|26443|192\.0\.2\.10/)).not.toBeInTheDocument()
    },
  )

  it('withholds direct examples when a failed command shares valid published data', async () => {
    const { pin } = await trust()
    publish(pin)
    Object.assign(window, { __CDNCA_NODE_UPGRADE_TRUST_SHA256__: pin, __CDNCA_CONTROL_CA_SHA256__: '' })
    renderWithProviders(<><NodeInstallPorts /><div data-testid="failed-command"><NodeInstallPorts gateway="unavailable" /></div></>)
    expect(await screen.findByText(/注册 gw\.example:29402/)).toBeVisible()
    const failed = within(screen.getByTestId('failed-command'))
    expect(failed.getByText(/无法核对网关和下载端口/)).toBeVisible()
    expect(failed.queryByText(/29402|20407|192\.0\.2\.10/)).not.toBeInTheDocument()
    expect(fetch).toHaveBeenCalledTimes(2)
  })

  it('rejects a tunnel host on a direct Gateway', async () => {
    const { pin, body } = await trust()
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => String(input).endsWith('/node-install-defaults')
      ? defaults(pin, { gateway_transport: 'grpc', gateway_tunnel_host: 'tunnel.example' })
      : new Response(body)))
    await expect(readInstallNetwork(pin, new AbortController().signal)).rejects.toThrow('invalid Gateway fallback entries')
  })

  it('aborts the second read when the first published file fails', async () => {
    const { pin } = await trust()
    const signals: AbortSignal[] = []
    vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL, options?: RequestInit) => {
      const path = String(input)
      if (path.endsWith('/node-install-defaults')) return Promise.reject(new Error('unavailable'))
      const signal = options!.signal as AbortSignal
      signals.push(signal)
      return new Promise<Response>((_resolve, reject) => signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')), { once: true }))
    }))
    const { readInstallNetwork } = await import('./nodeInstallNetwork')
    await act(async () => { await expect(readInstallNetwork(pin, new AbortController().signal)).rejects.toThrow('unavailable') })
    expect(signals).toHaveLength(1)
    expect(signals[0].aborted).toBe(true)
  })

  it('rejects malformed and out-of-range published ports', async () => {
    const { pin } = await trust()
    publish(pin)
    const { installAddress } = await import('./nodeInstallNetwork')
    for (const value of ['gw.example:0', 'gw.example:65536', 'gw.example:01', 'gw.example:443 ', undefined]) {
      expect(installAddress(value)).toBe(false)
    }
  })

  it('derives only the HTTPS management port from the origin used by install commands', () => {
    expect(managementHttpsPort('https://control.example:19445')).toBe(19445)
    expect(managementHttpsPort('https://control.example')).toBe(443)
    expect(managementHttpsPort('https://control.example:0')).toBeNull()
    expect(managementHttpsPort('https://control.example:65536')).toBeNull()
    expect(managementHttpsPort('http://localhost:5173')).toBeNull()
    expect(managementHttpsPort('https://user:pass@control.example')).toBeNull()
  })
})
