import { useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, App as AntApp, Button, Form, Input, Modal, Popconfirm, Progress, Radio, Select, Space, Tag, Typography, type TableColumnsType } from 'antd'
import { Ban, Plus, Trash2, Undo2, Upload } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { DataTable, PageHeader, PageSection, StatusTag } from '@cdnca/ui'

import { ApiError } from '../api/auth'
import {
  contentBlockManagePermission, contentBlocksApi, parseImportLines,
  type ContentBlock, type ContentBlockImportResult, type ContentBlockInput, type ContentBlockMatch, type ContentBlockStatus, type ContentBlockType,
} from '../api/contentBlocks'
import { sitesApi } from '../api/sites'
import { useSessionStore } from '../auth/session'
import { SearchInput } from '../components/SearchInput'
import '../i18n/contentBlock'
import './ContentBlockPage.css'

const PAGE_SIZE = 20
const GLOBAL = '__global__'

function codeOf(error: unknown): string {
  return error instanceof ApiError ? error.code : 'request_failed'
}

function useErrorText() {
  const { t } = useTranslation('contentBlock')
  return (error: unknown) => t(`errors.${codeOf(error)}`, { defaultValue: t('errors.failed', { code: codeOf(error) }) })
}

function useSites(token: string, search: string) {
  return useQuery({
    queryKey: ['content-block-sites', search],
    queryFn: async () => (await sitesApi.list(token, { page: 1, limit: 100, ...(search ? { domain: search } : {}) })).items,
    enabled: Boolean(token),
    staleTime: 30_000,
  })
}

function SiteSelect({ token, value, onChange, allowGlobal, placeholder, width = 240 }: {
  token: string; value?: string; onChange?: (value?: string) => void; allowGlobal?: boolean; placeholder: string; width?: number | string
}) {
  const { t } = useTranslation('contentBlock')
  const [search, setSearch] = useState('')
  const sites = useSites(token, search)
  const options = [
    ...(allowGlobal ? [{ value: GLOBAL, label: t('scopeGlobal') }] : []),
    ...(sites.data ?? []).map((site) => ({ value: site.id, label: site.domain })),
  ]
  return (
    <Select showSearch allowClear aria-label={t('site')} placeholder={placeholder} style={{ width }} filterOption={false}
      onSearch={setSearch} value={value} onChange={(next?: string) => onChange?.(next)} loading={sites.isFetching} options={options} />
  )
}

interface CreateValues { scope: 'site' | 'global'; site_id?: string; match: ContentBlockMatch; target: string; resource_type: ContentBlockType; reason: string }

function CreateModal({ admin, token, siteId, onClose }: { admin: boolean; token: string; siteId?: string; onClose: () => void }) {
  const { t } = useTranslation('contentBlock')
  const { message } = AntApp.useApp()
  const client = useQueryClient()
  const errorText = useErrorText()
  const [form] = Form.useForm<CreateValues>()
  const scope = Form.useWatch('scope', form) ?? 'site'
  const match = Form.useWatch('match', form) ?? 'url'
  const create = useMutation({
    mutationFn: (values: CreateValues) => contentBlocksApi.create(token, admin, {
      site_id: values.scope === 'global' ? null : values.site_id ?? null, match: values.match,
      target: values.target.trim(), resource_type: values.resource_type ?? '', reason: values.reason.trim(),
    }),
    onSuccess: () => {
      void message.success(t('created'))
      void client.invalidateQueries({ queryKey: ['content-blocks'] })
      onClose()
    },
  })
  const urlMatch = match === 'url' || match === 'url_prefix'
  const matchOptions = (['url', 'url_prefix', 'path', 'path_prefix'] as const)
    .filter((value) => scope === 'site' || value === 'url' || value === 'url_prefix')
    .map((value) => ({ value, label: t(`matchLabels.${value}`) }))
  const placeholder = { url: 'targetUrlPlaceholder', url_prefix: 'targetPrefixPlaceholder', path: 'targetPathPlaceholder', path_prefix: 'targetPathPrefixPlaceholder' }[match]
  return (
    <Modal open title={t('form.title')} okText={t('form.submit')} cancelText={t('form.cancel')} okButtonProps={{ danger: true }}
      confirmLoading={create.isPending} onCancel={onClose} onOk={() => form.submit()} destroyOnHidden>
      {create.error ? <Alert type="error" showIcon style={{ marginBottom: 12 }} message={errorText(create.error)} /> : null}
      <Form<CreateValues> form={form} layout="vertical" onFinish={(values) => create.mutate(values)}
        initialValues={{ scope: 'site', site_id: siteId, match: 'url', resource_type: '', reason: '' }}
        onValuesChange={(changed: Partial<CreateValues>) => {
          if (changed.scope === 'global' && !['url', 'url_prefix'].includes(form.getFieldValue('match'))) form.setFieldValue('match', 'url')
        }}>
        {admin ? (
          <Form.Item name="scope" label={t('form.scope')}>
            <Radio.Group options={[{ value: 'site', label: t('form.scopeSite') }, { value: 'global', label: t('form.scopeGlobal') }]} />
          </Form.Item>
        ) : null}
        {scope === 'site' ? (
          <Form.Item name="site_id" label={t('form.site')} rules={[{ required: true }]}>
            <SiteSelect token={token} placeholder={t('form.sitePlaceholder')} width="100%" />
          </Form.Item>
        ) : null}
        <Form.Item name="match" label={t('match')}>
          <Radio.Group optionType="button" options={matchOptions} />
        </Form.Item>
        <Form.Item name="target" label={urlMatch ? t('form.targetUrl') : t('form.targetPath')}
          rules={[{ required: true, whitespace: true, max: 4096 }, ...(urlMatch ? [] : [{ pattern: /^\//, message: t('errors.validation_error') }])]}>
          <Input placeholder={t(`form.${placeholder}`)} autoComplete="off" />
        </Form.Item>
        <Form.Item name="resource_type" label={t('type')} extra={t('form.typeHint')}>
          <Radio.Group options={[
            { value: '', label: t('typeLabels.any') }, { value: 'image', label: t('typeLabels.image') },
            { value: 'video', label: t('typeLabels.video') }, { value: 'audio', label: t('typeLabels.audio') },
          ]} />
        </Form.Item>
        <Form.Item name="reason" label={t('reason')} rules={[{ required: true, whitespace: true, max: 512 }]}>
          <Input.TextArea rows={2} placeholder={t('form.reasonPlaceholder')} />
        </Form.Item>
      </Form>
    </Modal>
  )
}
function ImportModal({ admin, token, siteId, onClose }: { admin: boolean; token: string; siteId?: string; onClose: () => void }) {
  const { t } = useTranslation('contentBlock')
  const client = useQueryClient()
  const errorText = useErrorText()
  const [target, setTarget] = useState<string | undefined>(siteId ?? (admin ? GLOBAL : undefined))
  const [text, setText] = useState('')
  const [reason, setReason] = useState('')
  const [result, setResult] = useState<ContentBlockImportResult>()
  const [progress, setProgress] = useState<{ done: number; total: number }>()
  const items = useMemo(() => parseImportLines(text, target === GLOBAL ? null : target ?? null, reason.trim()), [text, target, reason])
  const run = useMutation({
    mutationFn: (inputs: ContentBlockInput[]) =>
      contentBlocksApi.importAll(token, admin, inputs, (done, total) => setProgress({ done, total })),
    onSuccess: (value) => {
      setResult(value)
      setProgress(undefined)
    },
    onSettled: () => { void client.invalidateQueries({ queryKey: ['content-blocks'] }) },
  })
  return (
    <Modal open title={t('importForm.title')} okText={t('importForm.submit')} cancelText={t('form.cancel')} onCancel={onClose}
      confirmLoading={run.isPending} okButtonProps={{ danger: true, disabled: items.length === 0 || !target || Boolean(result) }}
      onOk={() => run.mutate(items)} destroyOnHidden>
      <Space direction="vertical" style={{ width: '100%' }}>
        {run.error ? <Alert type="error" showIcon message={errorText(run.error)}
          description={progress ? t('importForm.stopped', { done: progress.done, total: progress.total }) : undefined} /> : null}
        {run.isPending && progress && items.length > progress.done ? (
          <Progress percent={Math.round((progress.done / progress.total) * 100)} size="small"
            format={() => t('importForm.progress', { done: progress.done, total: progress.total })} />
        ) : null}
        {result ? (
          <Alert type={result.refused.length ? 'warning' : 'success'} showIcon
            message={t('importForm.result', { created: result.created.length, refused: result.refused.length })}
            description={result.refused.length ? (
              <ul className="cb-refused">
                {result.refused.slice(0, 50).map((line) => (
                  <li key={line.index}>{t('importForm.refusedLine', { index: line.index, reason: t(`errors.${line.code}`, { defaultValue: line.code }) })}</li>
                ))}
              </ul>
            ) : undefined} />
        ) : null}
        <SiteSelect token={token} value={target} onChange={setTarget} allowGlobal={admin} placeholder={t('form.sitePlaceholder')} width="100%" />
        <Typography.Text type="secondary">{t('importForm.hint')}</Typography.Text>
        <Input.TextArea rows={8} value={text} onChange={(event) => setText(event.target.value)} placeholder={t('importForm.placeholder')}
          aria-label={t('importForm.title')} spellCheck={false} />
        <Input value={reason} onChange={(event) => setReason(event.target.value)} maxLength={512}
          placeholder={t('importForm.defaultReason')} aria-label={t('importForm.defaultReason')} />
      </Space>
    </Modal>
  )
}

function LiftModal({ admin, token, item, onClose }: { admin: boolean; token: string; item: ContentBlock; onClose: () => void }) {
  const { t } = useTranslation('contentBlock')
  const { message } = AntApp.useApp()
  const client = useQueryClient()
  const errorText = useErrorText()
  const [reason, setReason] = useState('')
  const lift = useMutation({
    mutationFn: () => contentBlocksApi.lift(token, admin, item.id, reason.trim()),
    onSuccess: () => {
      void message.success(t('liftOk'))
      void client.invalidateQueries({ queryKey: ['content-blocks'] })
      onClose()
    },
  })
  return (
    <Modal open title={t('liftTitle')} okText={t('lift')} cancelText={t('form.cancel')} confirmLoading={lift.isPending}
      onCancel={onClose} onOk={() => lift.mutate()} destroyOnHidden>
      <Space direction="vertical" style={{ width: '100%' }}>
        {lift.error ? <Alert type="error" showIcon message={errorText(lift.error)} /> : null}
        <Typography.Text code className="cb-target">{item.host + item.path}</Typography.Text>
        <Input.TextArea rows={2} maxLength={512} value={reason} onChange={(event) => setReason(event.target.value)}
          placeholder={t('liftReason')} aria-label={t('liftReason')} />
      </Space>
    </Modal>
  )
}

export default function ContentBlockPage() {
  const { t } = useTranslation('contentBlock')
  const { message } = AntApp.useApp()
  const client = useQueryClient()
  const errorText = useErrorText()
  const token = useSessionStore((state) => state.accessToken) ?? ''
  const admin = useSessionStore((state) => state.principal?.scope_kind === 'platform')
  const canWrite = useSessionStore((state) => state.principal?.permissions.includes(contentBlockManagePermission) ?? false)
  const [params, setParams] = useSearchParams()
  const scope = params.get('site_id') ?? undefined
  const [status, setStatus] = useState<ContentBlockStatus | ''>('active')
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  const [modal, setModal] = useState<'create' | 'import' | { lift: ContentBlock }>()
  const siteId = scope && scope !== GLOBAL ? scope : undefined
  const query = { siteId, global: scope === GLOBAL, status, q: search, limit: PAGE_SIZE, offset: (page - 1) * PAGE_SIZE }
  const list = useQuery({
    queryKey: ['content-blocks', admin, query],
    queryFn: () => contentBlocksApi.list(token, admin, query),
    enabled: Boolean(token),
    placeholderData: keepPreviousData,
  })
  const remove = useMutation({
    mutationFn: (id: string) => contentBlocksApi.remove(token, admin, id),
    onSuccess: () => {
      void message.success(t('deleted'))
      void client.invalidateQueries({ queryKey: ['content-blocks'] })
    },
    onError: (error) => { void message.error(errorText(error)) },
  })
  const setScope = (value?: string) => {
    const next = new URLSearchParams(params)
    if (value) next.set('site_id', value)
    else next.delete('site_id')
    setParams(next, { replace: true })
    setPage(1)
  }
  const columns: TableColumnsType<ContentBlock> = [
    {
      title: t('target'), key: 'target', render: (_, item) => (
        <Space direction="vertical" size={2} className="cb-target-cell">
          <Typography.Text code className="cb-target">{item.host + item.path}</Typography.Text>
          <Space size={4} wrap>
            {item.site_id ? <Tag>{item.site_domain}</Tag> : <Tag color="blue">{t('globalTag')}</Tag>}
            {item.read_only ? <Tag>{t('readOnly')}</Tag> : null}
          </Space>
        </Space>
      ),
    },
    { title: t('match'), dataIndex: 'match', render: (value: ContentBlockMatch) => t(`matchLabels.${value}`) },
    { title: t('type'), dataIndex: 'resource_type', render: (value: ContentBlockType) => t(`typeLabels.${value || 'any'}`) },
    { title: t('reason'), dataIndex: 'reason', render: (value: string) => <Typography.Text className="cb-reason">{value}</Typography.Text> },
    {
      title: t('status'), key: 'status', render: (_, item) => item.status === 'active'
        ? <StatusTag status="error">{t('active')}</StatusTag>
        : <Space direction="vertical" size={2}>
          <StatusTag status="default">{t('lifted')}</StatusTag>
          {item.lifted_at ? <Typography.Text type="secondary">{t('liftedInfo', { user: item.lifted_by || '-', time: new Date(item.lifted_at).toLocaleString() })}</Typography.Text> : null}
        </Space>,
    },
    { title: t('createdBy'), dataIndex: 'created_by' },
    { title: t('createdAt'), dataIndex: 'created_at', render: (value: string) => new Date(value).toLocaleString() },
    {
      title: t('actions'), key: 'actions', fixed: 'right', render: (_, item) => canWrite && !item.read_only ? (
        <Space size={4}>
          {item.status === 'active'
            ? <Button size="small" icon={<Undo2 size={14} />} onClick={() => setModal({ lift: item })}>{t('lift')}</Button>
            : null}
          <Popconfirm title={t('deleteConfirm')} okText={t('delete')} cancelText={t('form.cancel')} okButtonProps={{ danger: true }}
            onConfirm={() => remove.mutate(item.id)}>
            <Button size="small" danger icon={<Trash2 size={14} />} aria-label={t('delete')} />
          </Popconfirm>
        </Space>
      ) : null,
    },
  ]
  return (
    <PageSection className="content-block" aria-labelledby="content-block-title">
      <PageHeader title={<span id="content-block-title"><Ban size={18} aria-hidden /> {t('title')}</span>} description={t('description')}
        extra={canWrite ? <Space wrap>
          <Button icon={<Upload size={14} />} onClick={() => setModal('import')}>{t('import')}</Button>
          <Button type="primary" icon={<Plus size={14} />} onClick={() => setModal('create')}>{t('add')}</Button>
        </Space> : null} />
      <Space wrap className="cb-toolbar">
        <SiteSelect token={token} value={scope} onChange={setScope} allowGlobal={admin} placeholder={t('sitePlaceholder')} />
        <Select<ContentBlockStatus | ''> aria-label={t('status')} value={status} style={{ width: 140 }}
          onChange={(value) => { setStatus(value); setPage(1) }}
          options={[{ value: '', label: t('statusAll') }, { value: 'active', label: t('active') }, { value: 'lifted', label: t('lifted') }]} />
        <SearchInput allowClear placeholder={t('search')} aria-label={t('search')} style={{ width: 260 }}
          onSearch={(value: string) => { setSearch(value); setPage(1) }} />
      </Space>
      {list.isError ? <Alert type="error" showIcon message={errorText(list.error)} /> : null}
      <DataTable<ContentBlock> rowKey="id" columns={columns} dataSource={list.data?.items ?? []} loading={list.isFetching}
        locale={{ emptyText: t('empty') }}
        pagination={{ current: page, pageSize: PAGE_SIZE, total: list.data?.total ?? 0, showSizeChanger: false, onChange: setPage }} />
      {modal === 'create' ? <CreateModal admin={admin} token={token} siteId={siteId} onClose={() => setModal(undefined)} /> : null}
      {modal === 'import' ? <ImportModal admin={admin} token={token} siteId={siteId} onClose={() => setModal(undefined)} /> : null}
      {modal && typeof modal === 'object' ? <LiftModal admin={admin} token={token} item={modal.lift} onClose={() => setModal(undefined)} /> : null}
    </PageSection>
  )
}
