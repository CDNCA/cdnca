import { useEffect, useRef, useState } from 'react'
import { Button, Input, Popconfirm, Space } from 'antd'
import { useTranslation } from 'react-i18next'
import { ApiError } from '../api/auth'
import { nodesApi } from '../api/nodes'
import './NodeListPage.locale'
import { FeedbackWhen } from '@cdnca/ui'
import { buildNodeInstallCommand, type InstallRuntime } from './nodeInstallCommands'
import type { CommandGateway } from './nodeInstallNetwork'

export default function NodeInstallCommand({ getAccessToken, errorText, onGateway }: {
  getAccessToken: () => string | null
  errorText: (error: ApiError) => string
  onGateway?: (gateway: CommandGateway) => void
}) {
  const { t, i18n } = useTranslation('nodes')
  const active = useRef(true)
  const [busy, setBusy] = useState(false)
  const [command, setCommand] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)
  const [forbidden, setForbidden] = useState(false)
  // Callers pass inline callbacks; read the latest ones without refetching.
  const props = useRef({ getAccessToken, errorText, onGateway })
  props.current = { getAccessToken, errorText, onGateway }

  const load = async (reset: boolean) => {
    const { getAccessToken, errorText } = props.current
    const accessToken = getAccessToken()
    // A lost reset response cannot establish that the old command still works.
    setCommand(null)
    setCopied(false)
    if (!accessToken) return props.current.onGateway?.('unavailable')
    const isCurrent = () => {
      if (!active.current) return false
      if (props.current.getAccessToken() === accessToken) return true
      props.current.onGateway?.('unavailable')
      return false
    }
    props.current.onGateway?.('pending')
    setBusy(true)
    setError(null)
    try {
      const result = reset
        ? await nodesApi.resetRegistrationCredential(accessToken)
        : await nodesApi.getRegistrationCredential(accessToken)
      if (!isCurrent()) return
      setCommand(buildNodeInstallCommand(result.credential, window.location.origin, window as InstallRuntime, i18n.resolvedLanguage, result.gateway))
      props.current.onGateway?.(result.gateway)
    } catch (cause) {
      if (!isCurrent()) return
      props.current.onGateway?.('unavailable')
      if (cause instanceof ApiError && cause.status === 403) setForbidden(true)
      setError(cause instanceof ApiError ? errorText(cause) : t('install.unavailable'))
    } finally {
      if (active.current) setBusy(false)
    }
  }

  useEffect(() => {
    active.current = true
    void load(false)
    return () => { active.current = false }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- fetch once per mount
  }, [])

  const copy = async () => {
    if (!command || !getAccessToken()) return
    try {
      await navigator.clipboard.writeText(command)
      if (active.current) { setCopied(true); setError(null) }
    } catch {
      if (active.current) setError(t('install.copyFailed'))
    }
  }

  return <>
    <p className="node-install-description">{t('install.reserveDescription')}</p>
    {error && <FeedbackWhen title={error} />}
    {command && <div className="node-install-command"><Input.TextArea aria-label={t('install.commandLabel')} value={command} readOnly autoSize={{ minRows: 3, maxRows: 8 }} /></div>}
    <Space wrap>
      <Button type="primary" disabled={forbidden || !command} loading={busy && !command} onClick={() => void copy()}>{t(copied ? 'install.copied' : 'install.copyCommand')}</Button>
      <Popconfirm title={t('install.resetTitle')} description={t('install.resetConfirm')} okText={t('install.resetOk')}
        okButtonProps={{ danger: true }} cancelText={t('install.resetCancel')} disabled={forbidden || busy} onConfirm={() => load(true)}>
        <Button danger disabled={forbidden || busy}>{t('install.reset')}</Button>
      </Popconfirm>
    </Space>
  </>
}
