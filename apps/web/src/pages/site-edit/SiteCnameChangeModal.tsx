import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Alert, Button, Form, Input, Modal, Radio, Select } from 'antd'
import { MODAL_WIDTH } from '@cdnca/ui'
import { useTranslation } from 'react-i18next'

import { ApiError } from '../../api/auth'
import { siteCnameApi, type SiteCnameChange } from '../../api/siteCname'
import type { SiteDetail } from '../../api/sites'
import { useSessionStore } from '../../auth/session'
import { localizedApiError } from '../../i18n/apiError'
import '../../i18n/siteCnameChange'

interface Props {
  open?: boolean
  detail: SiteDetail
  disabled: boolean
  accessToken?: string
  onClose: () => void
  onSaved: (saved: SiteDetail) => void
}

const refusalKeys: Record<string, string> = {
  cname_domain_unavailable: 'invalidDomain',
  cname_label_invalid: 'invalidLabel', cname_label_reserved: 'labelReserved', cname_label_taken: 'labelTaken',
  version_conflict: 'versionConflict', idempotency_conflict: 'idempotencyConflict', site_locked: 'siteLocked',
  site_dns_mutation_in_progress: 'busy',
  permission_denied: 'forbidden', not_found: 'notFound', validation_error: 'invalidRequest',
}

function sessionIdentity(siteID: string): string {
  const session = useSessionStore.getState()
  return JSON.stringify([siteID, session.sessionEpoch, session.principal?.scope_kind,
    session.principal?.scope_id, session.principal?.tenant_id, session.principal?.user_id])
}

export default function SiteCnameChangeModal({ open = true, detail, disabled, accessToken, onClose, onSaved }: Props) {
  const { t } = useTranslation('siteCnameChange')
  const session = useSessionStore()
  const token = accessToken ?? session.accessToken
  const identity = sessionIdentity(detail.id)
  const currentIdentity = useRef(identity)
  currentIdentity.current = identity
  useEffect(() => () => { currentIdentity.current = '' }, [])
  const [mode, setMode] = useState<'random' | 'specified'>('random')
  const [domain, setDomain] = useState<string>()
  const [label, setLabel] = useState(detail.basic.cname_custom_label ?? '')
  const [saving, setSaving] = useState(false)
  const savingRef = useRef(false)
  const [error, setError] = useState<string>()
  const [unconfirmed, setUnconfirmed] = useState(false)
  const attempt = useRef<{ identity: string; input: SiteCnameChange; key: string } | null>(null)
  const options = useQuery({
    queryKey: ['site-cname-options', identity], gcTime: 0, retry: false,
    enabled: open && Boolean(token) && !disabled, refetchOnWindowFocus: true,
    queryFn: async () => {
      if (sessionIdentity(detail.id) !== identity) throw new ApiError('Session changed', 403, 'permission_denied')
      const result = await siteCnameApi.options(token!, detail.id)
      if (sessionIdentity(detail.id) !== identity) throw new ApiError('Session changed', 403, 'permission_denied')
      return result
    },
  })
  const ready = options.isSuccess && !options.isFetching
  const domains = ready ? options.data.domains : []
  const selectedDomain = domain ?? (domains.includes(detail.basic.cname_domain ?? '')
    ? detail.basic.cname_domain : domains.length === 1 ? domains[0] : undefined)
  const normalizedLabel = label.trim().toLowerCase()
  const labelValid = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(normalizedLabel)
  const customAllowed = ready && options.data.allow_custom_label
  const allowed = !disabled && Boolean(token) && customAllowed && Boolean(selectedDomain && domains.includes(selectedDomain)) &&
    (mode === 'random' || customAllowed && labelValid)
  const frozen = saving || unconfirmed
  const close = () => {
    if (!attempt.current) {
      setMode('random')
      setDomain(undefined)
      setLabel(detail.basic.cname_custom_label ?? '')
      setError(undefined)
    }
    onClose()
  }

  const change = async () => {
    if (savingRef.current || !token || disabled) return
    if (!attempt.current) {
      if (!allowed || !selectedDomain) return
      attempt.current = { identity, key: `site-cname-${crypto.randomUUID()}`, input: {
        expected_version: detail.version, domain: selectedDomain,
        ...(mode === 'random' ? { mode: 'random' } : { mode: 'specified', label: normalizedLabel }),
      } }
    }
    const sent = attempt.current
    if (sent.identity !== identity || sent.identity !== sessionIdentity(detail.id)) return
    savingRef.current = true
    setSaving(true)
    setError(undefined)
    try {
      const saved = await siteCnameApi.change(token, detail.id, sent.input, sent.key)
      if (currentIdentity.current === sent.identity && sessionIdentity(detail.id) === sent.identity) {
        attempt.current = null
        setUnconfirmed(false)
        onSaved(saved)
      }
    } catch (cause) {
      if (currentIdentity.current !== sent.identity) return
      const unknown = !(cause instanceof ApiError) || cause.status === 0 || cause.status >= 500 ||
        cause.status === 408 || cause.status === 429 || cause.code === 'invalid_response'
      setUnconfirmed(unknown)
      if (!unknown) attempt.current = null
      const refusal = cause instanceof ApiError ? refusalKeys[cause.code] : undefined
      setError(unknown ? t('unconfirmed') : refusal ? t(refusal) : localizedApiError(cause))
    } finally {
      savingRef.current = false
      if (currentIdentity.current === sent.identity) setSaving(false)
    }
  }

  return <Modal className="site-cname-change-modal" title={t('title')} open={open} width={MODAL_WIDTH.S}
    onCancel={close} closable={{ 'aria-label': t('closeDialog') }} destroyOnHidden
    footer={<div className="cdnca-modal-footer">
      <Button onClick={close}>{t(unconfirmed ? 'close' : 'cancel')}</Button>
      <Button type="primary" loading={saving} disabled={disabled || !token || saving || (!unconfirmed && !allowed)}
        onClick={() => void change()}>{t(unconfirmed ? 'retry' : 'confirm')}</Button>
    </div>}>
      {disabled || !token || options.error instanceof ApiError && options.error.status === 403
        ? <Alert type="error" showIcon message={t('forbidden')} />
        : options.isError ? <Alert type="error" showIcon message={t('loadFailed')}
          action={<Button onClick={() => void options.refetch()}>{t('retry')}</Button>} />
          : !ready ? <span role="status">{t('loading')}</span>
            : domains.length === 0 ? <Alert type="warning" showIcon message={t('empty')} /> : null}
      <Form layout="vertical" requiredMark={false}>
        <Form.Item label={t('current')}>
          <span className="site-cname-current">{detail.basic.cname || '—'}</span>
        </Form.Item>
        <Form.Item label={t('mode')}>
          <Radio.Group aria-label={t('mode')} value={mode} disabled={frozen || !ready || disabled}
            onChange={(event) => { setMode(event.target.value); setError(undefined) }}>
            <Radio value="random">{t('random')}</Radio>
            <Radio value="specified" disabled={frozen || !customAllowed || disabled}>{t('specified')}</Radio>
          </Radio.Group>
        </Form.Item>
        {mode === 'specified' ? <Form.Item label={t('hostname')} htmlFor="site-cname-hostname"
          validateStatus={normalizedLabel && !labelValid ? 'error' : undefined} help={normalizedLabel && !labelValid ? t('invalidLabel') : undefined}>
          <Input id="site-cname-hostname" value={label} maxLength={63} disabled={frozen || !customAllowed || disabled}
            placeholder={t('hostnamePlaceholder')} onChange={(event) => { setLabel(event.target.value); setError(undefined) }} />
        </Form.Item> : null}
        <Form.Item label={t('domain')} htmlFor="site-cname-domain"
          validateStatus={ready && selectedDomain && !domains.includes(selectedDomain) ? 'error' : undefined}
          help={ready && selectedDomain && !domains.includes(selectedDomain) ? t('invalidDomain') : undefined}>
          <Select id="site-cname-domain" showSearch optionFilterProp="label" value={selectedDomain} disabled={frozen || !ready || disabled}
            placeholder={t('domainPlaceholder')} options={domains.map((item) => ({ value: item, label: item }))}
            onChange={(next) => { setDomain(next); setError(undefined) }} />
        </Form.Item>
      </Form>
      {selectedDomain && domains.includes(selectedDomain) ? <p data-testid="cname-label-preview">{t('preview')}{' '}
        <code>{mode === 'specified' ? `${normalizedLabel}.${selectedDomain}` : `${t('randomPreview')}.${selectedDomain}`}</code>
      </p> : null}
      <p className="site-basic-modal-help">{t('warning')}</p>
      {error ? <Alert type="error" showIcon message={error} /> : null}
  </Modal>
}
