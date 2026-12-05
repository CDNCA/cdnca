import { useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Badge, Button, Form, Input, Modal, Select } from 'antd'
import { useFeedbackMessage, useFeedback, FeedbackWhen, Table } from '@cdnca/ui'
import type { TableColumnsType } from 'antd'
import { Plus } from 'lucide-react'
import { useTranslation } from 'react-i18next'

import { ApiError } from '../../api/auth'
import { dnsPlatformApi, platformDNSAccountsKey, type PlatformDNSAccount, type PlatformDNSConnection } from '../../api/dnsPlatform'
import '../../i18n/dnsConfig'
import {
  dnsComPlanOf, dnsComPlans, dnsConfigCredentials, huaweiRegions, providerChoices, providerSpecs, type ProviderChoice,
} from './dnsProviderSpecs'

const newKey = (action: string) => `dns-account-${action}-${crypto.randomUUID()}`
// Official providers only; a third-party DNS plugin stays the default account's choice.
const choices = providerChoices.filter((value) => value !== 'plugin')

interface Draft {
  name: string; type: ProviderChoice; identifier: string; secret: string; region: string; projectID: string; plan: string; sourceIP: string
}

function draftFrom(account: PlatformDNSAccount | null): Draft {
  const type = (account?.provider_type as ProviderChoice | undefined) ?? 'dnspod_cn'
  const identifier = providerSpecs[type]?.identifier
  return {
    name: account?.name ?? '', type, secret: '',
    identifier: identifier ? account?.identifiers[identifier] ?? '' : '',
    region: account?.identifiers.region || huaweiRegions[0], projectID: account?.identifiers.project_id ?? '',
    plan: dnsComPlanOf(account?.identifiers.plan), sourceIP: account?.identifiers.source_ip ?? '',
  }
}

// 节点管理 > DNS配置 › DNS 账号: each CNAME domain keeps its hosting account.
export default function DnsAccountsPanel({ accessToken, owner, canManage }: { accessToken: string; owner: string[]; canManage: boolean }) {
  const { t } = useTranslation('dnsConfig')
  const queryClient = useQueryClient()
  const [messageApi, messageContext] = useFeedbackMessage()
  const feedback = useFeedback()
  const [modal, modalContext] = Modal.useModal()
  const key = platformDNSAccountsKey(owner)
  const accountsQuery = useQuery({ queryKey: key, queryFn: () => dnsPlatformApi.accounts(accessToken), retry: false })
  const [editor, setEditor] = useState<{ account: PlatformDNSAccount | null } | null>(null)
  const [draft, setDraft] = useState<Draft>(draftFrom(null))
  const [problem, setProblem] = useState<string | null>(null)
  const [connection, setConnection] = useState<{ ok: boolean; text: string } | null>(null)
  const saveKey = useRef<string | null>(null)
  const spec = providerSpecs[draft.type]
  const [idLabel, secretLabel] = spec.labels
  const failure = (fallback: string, cause: unknown) => {
    const code = cause instanceof ApiError ? cause.code : ''
    if (code === 'validation_error' && cause instanceof ApiError && cause.field === 'name') return t('accounts.nameInvalid')
    if (code === 'validation_error' && cause instanceof ApiError && cause.field === 'provider_type') return t('accounts.ttlTooLow')
    return t(`errors.codes.${code}`, { defaultValue: '' }) || `${fallback}${code ? ` (${code})` : ''}`
  }
  const refresh = async () => {
    await queryClient.invalidateQueries({ queryKey: key })
    await queryClient.invalidateQueries({ queryKey: ['dns-platform-config', ...owner] })
    await queryClient.invalidateQueries({ queryKey: ['dns-platform-zones', ...owner] })
  }
  const edit = (patch: Partial<Draft>) => {
    saveKey.current = null
    setProblem(null)
    setConnection(null)
    setDraft((value) => ({ ...value, ...patch }))
  }
  const open = (account: PlatformDNSAccount | null) => {
    saveKey.current = null
    setProblem(null)
    setConnection(null)
    setDraft(draftFrom(account))
    setEditor({ account })
  }
  const account = editor?.account ?? null
  // The stored credentials apply only to the same provider and identifiers.
  const keepsCredentials = account !== null && account.provider_type === draft.type && account.secret_saved &&
    JSON.stringify(dnsConfigCredentials(draft.type, { ...draft, secret: 'x' }))
      === JSON.stringify(dnsConfigCredentials(draft.type, { ...draftFrom(account), secret: 'x' }))
  const entered = draft.secret.trim() ? dnsConfigCredentials(draft.type, draft) : null
  const validate = (forTest: boolean): string | null => {
    if (!forTest && !/^\S(.{0,62}\S)?$/.test(draft.name)) return t('accounts.nameInvalid')
    if (spec.identifier && !draft.identifier.trim()) return t('errors.identifierRequired', { label: idLabel })
    if (draft.type === 'huawei' && !/^[a-f0-9]{32}$/.test(draft.projectID.trim())) return t('errors.projectRequired')
    if (draft.secret.trim() && !entered) return t('errors.sourceIPRequired')
    if (!draft.secret.trim() && !keepsCredentials) return t('errors.secretRequired', { label: secretLabel })
    return null
  }
  const saveMutation = useMutation({
    mutationFn: () => {
      saveKey.current ??= newKey(account ? 'update' : 'create')
      const input = { name: draft.name, provider_type: draft.type, ...(entered ? { credentials: entered } : {}) }
      return account ? dnsPlatformApi.updateAccount(accessToken, account, input, saveKey.current)
        : dnsPlatformApi.createAccount(accessToken, input, saveKey.current)
    },
    onSuccess: async () => {
      saveKey.current = null
      setEditor(null)
      messageApi.success(t('accounts.saved'))
      await refresh()
    },
    onError: (cause) => {
      const code = cause instanceof ApiError ? cause.code : ''
      if (code === 'validation_error' || code === 'provider_credentials_rejected' || code === 'provider_credentials_invalid') saveKey.current = null
      setProblem(failure(t('errors.saveFailed'), cause))
    },
  })
  const describe = (result: PlatformDNSConnection) => {
    const hosted = result.zones.filter((zone) => zone.status === 'hosted').map((zone) => zone.name)
    const missing = result.zones.filter((zone) => zone.status === 'not_hosted').map((zone) => zone.name)
    return missing.length > 0 ? t('connection.notHosted', { names: missing.join('、') })
      : result.zones.length === 0 ? t('connection.noZones')
        : hosted.length === result.zones.length ? t('connection.hosted', { names: hosted.join('、') }) : t('connection.unchecked')
  }
  const testMutation = useMutation({
    mutationFn: (target: PlatformDNSAccount | null) => {
      const input = { provider_type: target && !editor ? target.provider_type : draft.type, ...(editor && entered ? { credentials: entered } : {}) }
      // A new account is tested through the default endpoint: only the
      // credentials matter, its domain list belongs to the default account.
      return target ? dnsPlatformApi.testAccount(accessToken, target, input) : dnsPlatformApi.testConnection(accessToken, input)
    },
    onSuccess: (result, target) => {
      const text = target ? describe(result) : t('accounts.connected')
      if (editor) setConnection({ ok: true, text })
      else messageApi.success(`${target?.name ?? ''}：${text}`)
    },
    onError: (cause, target) => {
      const text = t('connection.failed', { reason: failure(t('errors.saveFailed'), cause) })
      if (editor) setConnection({ ok: false, text })
      else feedback.error(`${target?.name ?? ''}：${text}`)
    },
  })
  const deleteMutation = useMutation({
    mutationFn: (target: PlatformDNSAccount) => dnsPlatformApi.deleteAccount(accessToken, target, newKey('delete')),
    onSuccess: async () => {
      messageApi.success(t('accounts.deleted'))
      await refresh()
    },
    onError: async (cause) => {
      feedback.error(failure(t('errors.deleteFailed'), cause))
      await refresh()
    },
  })
  const defaultMutation = useMutation({
    mutationFn: (target: PlatformDNSAccount) => dnsPlatformApi.setDefaultAccount(accessToken, target, newKey('default')),
    onSuccess: async () => {
      messageApi.success(t('accounts.defaultSaved'))
      await refresh()
    },
    onError: async (cause) => {
      feedback.error(failure(t('errors.saveFailed'), cause))
      await refresh()
    },
  })
  const confirmDelete = (target: PlatformDNSAccount) => void modal.confirm({
    title: t('actions.delete'), content: t('accounts.deleteConfirm', { name: target.name }), okText: t('actions.ok'),
    cancelText: t('actions.cancel'), okButtonProps: { danger: true }, onOk: () => deleteMutation.mutateAsync(target),
  })
  const columns: TableColumnsType<PlatformDNSAccount> = [
    { title: t('accounts.id'), key: 'display_id', width: 80, render: (_, row) => row.display_id },
    { title: t('accounts.name'), key: 'name', width: 220,
      render: (_, row) => <span>{row.name === row.provider_type ? t(`providers.${row.provider_type}`, { defaultValue: row.name }) : row.name}
        {row.is_default ? <> <Badge color="blue" text={t('accounts.defaultBadge')} /></> : null}</span> },
    { title: t('accounts.provider'), key: 'provider_type',
      render: (_, row) => t(`providers.${row.provider_type}`, { defaultValue: row.provider_type }) },
    { title: t('accounts.zones'), key: 'zones', width: 160, align: 'center',
      render: (_, row) => row.zones },
    {
      title: t('accounts.actions'), key: 'actions', width: 320, align: 'center', render: (_, row) => {
        return <span className="dns-zone-actions">
          {!row.is_default ? <Button type="link" size="small" disabled={!canManage || !row.secret_saved || defaultMutation.isPending}
            aria-label={t('accounts.setDefaultRow', { name: row.name })} loading={defaultMutation.isPending && defaultMutation.variables?.id === row.id}
            onClick={() => defaultMutation.mutate(row)}>{t('accounts.setDefault')}</Button> : null}
          <Button type="link" size="small" disabled={!canManage} aria-label={t('accounts.editRow', { name: row.name })}
            onClick={() => open(row)}>{t('actions.edit')}</Button>
          <Button type="link" size="small" disabled={!canManage || testMutation.isPending} aria-label={t('accounts.testRow', { name: row.name })}
            onClick={() => testMutation.mutate(row)}>{t('actions.test')}</Button>
          <Button type="link" size="small" danger disabled={!canManage || row.is_default} aria-label={t('accounts.deleteRow', { name: row.name })}
            onClick={() => confirmDelete(row)}>{t('actions.delete')}</Button>
        </span>
      },
    },
  ]
  const enter = (label: string) => t('placeholders.enter', { label })

  return <section className="dns-accounts-panel" aria-labelledby="dns-accounts-title">
    {messageContext}{modalContext}
    <div className="dns-accounts-heading">
      <h2 id="dns-accounts-title">{t('accounts.title')}</h2>
      <Button icon={<Plus size={14} />} disabled={!canManage} onClick={() => open(null)}>{t('accounts.add')}</Button>
    </div>
    {accountsQuery.isError ? <FeedbackWhen title={t('accounts.loadFailed')}
      action={<Button size="small" onClick={() => void accountsQuery.refetch()}>{t('actions.retry')}</Button>} /> : null}
    <Table<PlatformDNSAccount> rowKey="id" size="middle" columns={columns}
      dataSource={accountsQuery.isError ? [] : accountsQuery.data ?? []}
      loading={accountsQuery.isFetching} pagination={false} scroll={{ x: 'max-content' }}
      locale={{ emptyText: t('accounts.empty') }} />
    <Modal open={editor !== null} title={account ? t('accounts.editTitle') : t('accounts.addTitle')} width={560} destroyOnHidden
      onCancel={() => setEditor(null)} footer={[
        <Button key="test" loading={testMutation.isPending} onClick={() => {
          const message = validate(true)
          if (message) setProblem(message)
          else testMutation.mutate(account)
        }}>{t('actions.test')}</Button>,
        <Button key="cancel" onClick={() => setEditor(null)}>{t('actions.cancel')}</Button>,
        <Button key="ok" type="primary" loading={saveMutation.isPending} onClick={() => {
          const message = validate(false)
          if (message) setProblem(message)
          else saveMutation.mutate()
        }}>{t('actions.ok')}</Button>,
      ]}>
      <Form className="dns-zone-form" labelCol={{ flex: '112px' }} labelAlign="right" colon={false}>
        <Form.Item label={t('accounts.nameLabel')}>
          <Input aria-label={t('accounts.name')} value={draft.name} maxLength={64} autoComplete="off" placeholder={t('accounts.namePlaceholder')}
            onChange={(event) => edit({ name: event.target.value })} />
        </Form.Item>
        <Form.Item label={t('fields.provider')}>
          <Select aria-label={t('fields.provider')} value={draft.type} virtual={false}
            options={choices.map((value) => ({ value, label: t(`providers.${value}`) }))}
            onChange={(type: ProviderChoice) => edit({ ...draftFrom(null), name: draft.name, type })} />
        </Form.Item>
        {spec.identifier ? <Form.Item label={idLabel}>
          <Input aria-label={idLabel} value={draft.identifier} autoComplete="off" placeholder={enter(idLabel)}
            onChange={(event) => edit({ identifier: event.target.value })} />
        </Form.Item> : null}
        <Form.Item label={secretLabel}>
          <Input.Password aria-label={secretLabel} value={draft.secret} autoComplete="new-password"
            placeholder={keepsCredentials ? t('placeholders.secretKept') : enter(secretLabel)} onChange={(event) => edit({ secret: event.target.value })} />
        </Form.Item>
        {draft.type === 'huawei' ? <>
          <Form.Item label={t('fields.region')}>
            <Select aria-label={t('fields.region')} value={draft.region} options={huaweiRegions.map((value) => ({ value, label: value }))}
              onChange={(region: string) => edit({ region })} />
          </Form.Item>
          <Form.Item label={t('fields.projectID')}>
            <Input aria-label={t('fields.projectID')} value={draft.projectID} autoComplete="off" placeholder={enter(t('fields.projectID'))}
              onChange={(event) => edit({ projectID: event.target.value })} />
          </Form.Item>
        </> : null}
        {draft.type === 'namecheap' ? <Form.Item label={t('fields.sourceIP')} extra={t('hints.namecheapSourceIP')}>
          <Input aria-label={t('fields.sourceIP')} value={draft.sourceIP} autoComplete="off" placeholder={enter(t('fields.sourceIP'))}
            onChange={(event) => edit({ sourceIP: event.target.value })} />
        </Form.Item> : null}
        {draft.type === 'dns_com' ? <Form.Item label={t('fields.dnsComPlan')} extra={t('hints.dnsComPlan')}>
          <Select aria-label={t('fields.dnsComPlan')} value={dnsComPlanOf(draft.plan)}
            options={dnsComPlans.map((value) => ({ value, label: t(`dnsComPlans.${value}`) }))} onChange={(plan: string) => edit({ plan })} />
        </Form.Item> : null}
        {problem ? <p className="dns-status is-error" role="alert"><i aria-hidden="true" />{problem}</p> : null}
        {connection ? <p className={`dns-status ${connection.ok ? 'is-ok' : 'is-error'}`} role="status" aria-live="polite">
          <i aria-hidden="true" />{connection.text}</p> : null}
      </Form>
    </Modal>
  </section>
}
