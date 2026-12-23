import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { type CommandGateway, managementHttpsPort, readInstallNetwork } from './nodeInstallNetwork'
import type { InstallRuntime } from './nodeInstallCommands'
import './NodeListPage.locale'
import './NodeInstallPorts.css'

export default function NodeInstallPorts({ gateway, revision, origin }: { gateway?: CommandGateway; revision?: string; origin?: string }) {
  const { t } = useTranslation('nodes', { keyPrefix: 'install.ports' })
  const managementPort = managementHttpsPort(origin ?? (typeof window === 'undefined' ? '' : window.location.origin))
  const digest = typeof window === 'undefined' ? undefined : (window as InstallRuntime).__CDNCA_NODE_UPGRADE_TRUST_SHA256__
  const pin = typeof digest === 'string' && /^[0-9a-f]{64}$/.test(digest) ? digest : undefined
  const query = useQuery({
    queryKey: ['node-install-network', pin, revision],
    enabled: Boolean(pin), retry: false, staleTime: 15_000, gcTime: 60_000,
    queryFn: ({ signal }) => readInstallNetwork(pin!, AbortSignal.any([signal, AbortSignal.timeout(8000)])),
  })
  const data = query.data
  // An explicit gRPC entry in the copied command overrides the file. Never
  // suggest firewall changes when the two published views disagree.
  const mismatch = typeof gateway === 'object' && data && (data.transport !== 'grpc' ||
    gateway.enrollment_address !== data.enrollment || gateway.address !== data.channel || gateway.server_name !== data.serverName)
  const unavailable = !pin || query.isError || gateway === 'unavailable' || mismatch
  const ready = !unavailable && !query.isFetching && gateway !== 'pending' && data
  const directPorts = new Set<number>()
  if (ready) {
    if (data.transport === 'grpc') directPorts.add(data.enrollmentPort).add(data.channelPort)
    for (const { address, transport } of data.endpoints) {
      if (transport === 'grpc') directPorts.add(Number(address.slice(address.lastIndexOf(':') + 1)))
    }
  }
  const gatewayPorts = [...directPorts].sort((a, b) => a - b)
  return <section aria-label={t('title')} className="node-install-ports">
    <dl>
      <dt>{t('incoming')}</dt><dd>{t('business')}</dd>
      <dt>{t('outgoing')}</dt>
      <dd aria-live="polite">
        {managementPort !== null && <>{t('management', { port: managementPort })}{' · '}</>}
        {ready ? <>
          {t(data.transport === 'ws' ? 'tunnel' : 'direct', {
            enrollment: data.enrollment, channel: data.channel, enrollmentPort: data.enrollmentPort, channelPort: data.channelPort,
          })}
          {data.endpoints.length > 0 && ` · ${t('fallback', { entries: data.endpoints.map((endpoint) => `${endpoint.address} ${endpoint.transport}`).join('、') })}`}
          {' · '}{t('download', { port: data.download })}
        </> : unavailable ? t('unknown') : t('loading')}</dd>
      <dt>{t('local')}</dt><dd>{t('checks')}</dd>
    </dl>
    {ready && <>
      <p>{t(data.transport === 'ws' ? 'proxy' : 'limit')}</p>
      {data.transport === 'ws' && gatewayPorts.length > 0 && <p>{t('fallbackLimit')}</p>}
    </>}
    <details>
      <summary>{t('examples')}</summary>
      <p>{t('exampleNode')}</p>
      <pre>{'ufw allow 80/tcp\nufw allow 443/tcp\n\nfirewall-cmd --permanent --add-port=80/tcp --add-port=443/tcp\nfirewall-cmd --reload'}</pre>
      {gatewayPorts.length > 0 && <><p>{t('exampleGateway', { ports: gatewayPorts.join('、') })}</p>
        <pre>{gatewayPorts.map((port) => `ufw allow from 192.0.2.10 to any port ${port} proto tcp`).join('\n') +
          `\n\n${gatewayPorts.map((port) => `firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="192.0.2.10/32" port port="${port}" protocol="tcp" accept'`).join('\n')}\nfirewall-cmd --reload`}</pre>
      </>}
    </details>
  </section>
}
