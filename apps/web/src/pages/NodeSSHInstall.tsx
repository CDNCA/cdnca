import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Button, Checkbox, Form, Input, InputNumber, Modal, Radio, Space, Tag } from 'antd'
import { useTranslation } from 'react-i18next'
import { ApiError } from '../api/auth'
import { nodeSSHInstallApi, parseHosts, restrictAllowOf, restrictErrorText, type SSHInstallJob } from '../api/nodeSSHInstall'
import { userLocales } from '../i18n'
import { nodeSSHInstallMessages } from './NodeSSHInstall.locale'
import './NodeSSHInstall.css'
import { FeedbackWhen, Table, useFeedbackMessage } from '@cdnca/ui'

interface FormValues {
  hosts: string
  port: number
  username: string
  auth: 'password' | 'private_key'
  password?: string
  private_key?: string
  restrict_ssh?: boolean
  restrict_allow?: string
}

// A succeeded job with one of these codes: installed and connected but not
// serving yet (waiting for the first license ticket, installation banned, or
// ticket expired); shown on its own instead of "done", with the cause.
const notServingCodes = ['installed_pending_initialization', 'installed_pending_ticket', 'installed_banned', 'installed_ticket_expired', 'installed_resume_failed']
const notServing = (job: SSHInstallJob) => job.state === 'succeeded' && notServingCodes.includes(job.failure_code)

const stateColors: Record<string, string> = {
  awaiting_host_key: 'gold', pending: 'blue', running: 'processing', succeeded: 'success', failed: 'error', cancelled: 'default',
}

// SSH remote install: the controller logs in to each host (after the
// operator confirms its host key fingerprint) and runs the same install
// command the "copy command" tab shows. Secrets are sent once and never
// shown again.
export default function NodeSSHInstall({ getAccessToken, errorText, single = false }: {
  getAccessToken: () => string | null
  errorText: (error: ApiError) => string
  // single: one server per submit (the SSH tab's single install card).
  single?: boolean
}) {
  const { t, i18n } = useTranslation('nodeSSHInstall')
  const timeLocale = userLocales.find((locale) => locale === i18n.resolvedLanguage) ?? 'zh-CN'
  const [form] = Form.useForm<FormValues>()
  const [jobs, setJobs] = useState<SSHInstallJob[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // Last successful status read, and the failure of the latest read (the
  // previous rows stay on screen, marked as possibly out of date).
  const [refreshedAt, setRefreshedAt] = useState<Date | null>(null)
  const [refreshError, setRefreshError] = useState<string | null>(null)
  const [acting, setActing] = useState<string[]>([])
  const active = useRef(true)
  const auth = Form.useWatch('auth', form) ?? 'password'
  const restrict = Form.useWatch('restrict_ssh', form) === true

  const fail = (cause: unknown) => setError(restrictErrorText(cause, errorText))

  // Install jobs run on the controller: reading the newest jobs (every
  // batch) brings back the ones started before this dialog was closed.
  const refresh = (accessToken: string) => nodeSSHInstallApi.list(accessToken).then((next) => {
    if (!active.current) return
    setJobs(next)
    setRefreshedAt(new Date())
    setRefreshError(null)
  }, (cause: unknown) => {
    if (!active.current) return
    if (cause instanceof ApiError && cause.status === 403) {
      // No longer allowed: drop the rows so nothing stays actionable.
      setJobs([])
      setRefreshedAt(null)
    }
    setRefreshError(cause instanceof ApiError ? errorText(cause) : t('errors.unavailable'))
  })

  useEffect(() => {
    active.current = true
    const accessToken = getAccessToken()
    if (accessToken) void refresh(accessToken)
    return () => { active.current = false }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- read once on open
  }, [])

  // Poll while any job can still change; a failed read keeps polling.
  useEffect(() => {
    if (!jobs.some((job) => ['awaiting_host_key', 'pending', 'running'].includes(job.state))) return
    const timer = window.setInterval(() => {
      const accessToken = getAccessToken()
      if (accessToken) void refresh(accessToken)
    }, 3000)
    return () => window.clearInterval(timer)
    // eslint-disable-next-line react-hooks/exhaustive-deps -- refresh only sets state
  }, [jobs, getAccessToken])

  const submit = async (values: FormValues) => {
    const accessToken = getAccessToken()
    if (!accessToken) return
    const hosts = parseHosts(values.hosts)
    if (hosts.length === 0 || hosts.length > 100 || (single && hosts.length !== 1)) {
      setError(t('validation.hosts'))
      return
    }
    setBusy(true)
    setError(null)
    try {
      const created = await nodeSSHInstallApi.create(accessToken, {
        hosts, port: values.port, username: values.username.trim(), restrict_ssh: values.restrict_ssh === true,
        language: i18n.resolvedLanguage ?? 'zh-CN', ...restrictAllowOf(values.restrict_ssh === true, values.restrict_allow ?? ''),
        ...(values.auth === 'password' ? { password: values.password } : { private_key: values.private_key }),
      })
      if (!active.current) return
      const ids = new Set(created.map((job) => job.id))
      setJobs((current) => [...created, ...current.filter((job) => !ids.has(job.id))])
      // The secret is not kept in the form once sent.
      form.setFieldsValue({ password: undefined, private_key: undefined })
    } catch (cause) {
      if (active.current) fail(cause)
    } finally {
      if (active.current) setBusy(false)
    }
  }

  const act = async (job: SSHInstallJob, action: 'confirm' | 'cancel') => {
    const accessToken = getAccessToken()
    if (!accessToken || acting.includes(job.id)) return
    setActing((current) => [...current, job.id])
    try {
      const updated = action === 'confirm'
        ? await nodeSSHInstallApi.confirmHostKey(accessToken, job.id, job.host_key_sha256)
        : await nodeSSHInstallApi.cancel(accessToken, job.id)
      if (active.current) setJobs((current) => current.map((item) => item.id === updated.id ? updated : item))
    } catch (cause) {
      if (active.current) fail(cause)
    } finally {
      if (active.current) setActing((current) => current.filter((id) => id !== job.id))
    }
  }

  return <div className="node-ssh-install">
    <p className="node-install-description">{t('description')}</p>
    {error ? <FeedbackWhen title={error} onClose={() => setError(null)} /> : null}
    <Form form={form} layout="vertical" onFinish={(values) => void submit(values)} requiredMark={false}
      initialValues={{ port: 22, username: 'root', auth: 'password' }}>
      {single
        ? <Form.Item name="hosts" label={t('fields.host')} rules={[{ required: true, whitespace: true, message: t('validation.host') }]}>
          <Input aria-label={t('fields.host')} autoComplete="off" spellCheck={false} placeholder={t('placeholders.host')} />
        </Form.Item>
        : <Form.Item name="hosts" label={t('fields.hosts')} extra={t('help.hosts')}
          rules={[{ required: true, whitespace: true, message: t('validation.hosts') }]}>
          <Input.TextArea aria-label={t('fields.hosts')} rows={4} placeholder={t('placeholders.hosts')} />
        </Form.Item>}
      <Space wrap align="start">
        <Form.Item name="port" label={t('fields.port')} rules={[{ required: true, type: 'integer', min: 1, max: 65535, message: t('validation.port') }]}>
          <InputNumber aria-label={t('fields.port')} min={1} max={65535} precision={0} />
        </Form.Item>
        <Form.Item name="username" label={t('fields.username')} rules={[{ required: true, pattern: /^[a-z_][a-z0-9_.-]{0,31}$/, message: t('validation.username') }]}>
          <Input aria-label={t('fields.username')} autoComplete="off" />
        </Form.Item>
      </Space>
      <Form.Item name="auth" label={t('fields.auth')}>
        <Radio.Group optionType="button" options={[
          { value: 'password', label: t('values.password') }, { value: 'private_key', label: t('values.privateKey') },
        ]} />
      </Form.Item>
      {auth === 'password'
        ? <Form.Item name="password" label={t('fields.password')} extra={t('help.password')} rules={[{ required: true, message: t('validation.secret') }]}>
          <Input.Password aria-label={t('fields.password')} autoComplete="new-password" />
        </Form.Item>
        : <Form.Item name="private_key" label={t('fields.privateKey')} extra={t('help.privateKey')} rules={[{ required: true, message: t('validation.secret') }]}>
          <Input.TextArea aria-label={t('fields.privateKey')} rows={4} autoComplete="off" spellCheck={false} />
        </Form.Item>}
      <Form.Item name="restrict_ssh" valuePropName="checked" extra={t('help.restrictSSH')}>
        <Checkbox>{t('fields.restrictSSH')}</Checkbox>
      </Form.Item>
      {restrict ? <Form.Item name="restrict_allow" label={t('fields.restrictAllow')} extra={t('help.restrictAllow')}>
        <Input.TextArea aria-label={t('fields.restrictAllow')} rows={2} placeholder={t('placeholders.restrictAllow')} spellCheck={false} />
      </Form.Item> : null}
      <Button type="primary" htmlType="submit" loading={busy}>{t('actions.start')}</Button>
    </Form>
    {refreshError ? <FeedbackWhen type="warning" title={t('errors.refreshFailed', { reason: refreshError })} /> : null}
    {jobs.length > 0 ? <>
      <p className="node-install-description">{t('help.hostKey')}</p>
      {refreshedAt ? <p className="node-install-description">{t('help.refreshedAt', { time: refreshedAt.toLocaleTimeString(timeLocale) })}</p> : null}
      <SSHInstallJobsTable jobs={jobs} acting={acting} onAct={(job, action) => void act(job, action)} />
    </> : null}
  </div>
}

// RestrictAllowField: "also allow" addresses next to "only the controller may
// SSH" (batch install); empty: the controller's egress only.
export function RestrictAllowField({ id, value, onChange }: { id: string; value: string; onChange: (value: string) => void }) {
  const { t } = useTranslation('nodeSSHInstall')
  return <div className="node-ssh-restrict-allow">
    <label className="node-ssh-label" htmlFor={id}>{t('fields.restrictAllow')}</label>
    <Input.TextArea id={id} rows={2} value={value} onChange={(event) => onChange(event.target.value)}
      placeholder={t('placeholders.restrictAllow')} spellCheck={false} />
    <p className="node-ssh-help">{t('help.restrictAllow')}</p>
  </div>
}

// Installer output is remote input. Only translate known events, never render the line itself.
type Failure = [reason: string, next: string, command: keyof typeof nodeSSHInstallMessages['zh-CN']['details']['commands']]
const failureCodes: Record<string, Failure> = {
  host_key_mismatch: ['details.hostKeyMismatch', 'details.hostKeyMismatchNext', 'ssh'],
  ssh_unreachable: ['details.sshUnreachable', 'details.sshUnreachableNext', 'ssh'],
  ssh_auth_failed: ['details.sshAuthFailed', 'details.sshAuthFailedNext', 'ssh'],
  install_timeout: ['details.installTimeout', 'details.installTimeoutNext', 'install'],
  credential_unavailable: ['details.credentialUnavailable', 'details.credentialUnavailableNext', 'credentials'],
  registration_unavailable: ['details.registrationUnavailable', 'details.registrationUnavailableNext', 'credentials'],
}
const failureEvents: Record<string, Failure> = {
  existing_cdnca: ['details.existingCdnca', 'details.existingCdncaNext', 'preflight'],
  existing_path: ['details.existingPath', 'details.existingPathNext', 'preflight'],
  third_party_service: ['details.service', 'details.serviceNext', 'preflight'],
  unknown_service: ['details.unknownService', 'details.serviceNext', 'preflight'],
  nginx_service: ['details.nginx', 'details.serviceNext', 'preflight'],
  port_conflict: ['details.ports', 'details.portsNext', 'preflight'],
  unsupported_os: ['details.os', 'details.osNext', 'preflight'],
  permission_denied: ['details.permissionDenied', 'details.permissionDeniedNext', 'sudo'],
  ssh_disconnected: ['details.disconnected', 'details.disconnectedNext', 'ssh'],
  script_download_failed: ['details.scriptDownloadFailed', 'details.downloadFailedNext', 'script'],
  download_failed: ['details.downloadFailed', 'details.downloadFailedNext', 'download'],
  package_rejected: ['details.packageRejected', 'details.packageRejectedNext', 'verify'],
  preflight_failed: ['details.preflight', 'details.logs', 'preflight'],
  install_failed: ['failures.install_failed', 'details.logs', 'install'],
}

function installerEvent(line: string) {
  if (!line.startsWith('[cdnca-edge] ')) return
  const body = line.slice('[cdnca-edge] '.length).trimStart()
  const event = /^event: (stage:[1-8]|[a-z_]+)$/.exec(body)?.[1]
  if (event && (event.startsWith('stage:') || Object.hasOwn(nodeSSHInstallMessages['zh-CN'].details.events, event))) return event
  // During a rolling update the previous API can still send raw progress.
  const stage = /^(?:[✓✗!] )?\[([1-8])\/8\] /.exec(body)?.[1]
  if (stage) return `stage:${stage}`
  if (/^\[NODE_CONFLICT_CDNCA_(?:UNIT|PATH)\] /.test(body)) return 'existing_cdnca'
  if (body.startsWith('[NODE_CONFLICT_PORT] ')) return 'port_conflict'
  if (body.startsWith('[NODE_CONFLICT_UNKNOWN_UNIT] ')) return 'unknown_service'
  if (body.startsWith('[NODE_CONFLICT_OTHER_UNIT] ')) return 'third_party_service'
  if (body.startsWith('[NODE_CONFLICT_OTHER_PATH] ')) return 'existing_path'
  if (body === 'downloading' || body === 'downloading signed native node release') return 'downloading'
  const pathPrefix = 'error: first install refused: existing path '
  if (body.startsWith(pathPrefix)) {
    const path = body.slice(pathPrefix.length).split(/\s/, 1)[0]
    const roots = ['/etc/cdnca', '/etc/cdnca-edge-agent', '/opt/cdnca', '/opt/cdnca-node',
      '/usr/lib/cdnca-edge-agent', '/usr/local/bin/cdnca', '/usr/local/share/cdnca', '/usr/sbin/cdnca',
      '/var/lib/cdnca-edge', '/var/lib/cdnca-edge-agent',
      '/var/lib/cdnca-edge-agent-backups', '/var/lib/cdnca-edge-agent-helper', '/var/lib/cdnca-edge-agent-packaging',
      '/var/lib/cdnca-node-monitoring', '/var/lib/site-runtime', '/var/log/cdnca-edge-agent']
    return roots.some((root) => path === root || path.startsWith(`${root}/`)) ? 'existing_cdnca' : 'existing_path'
  }
  if (body === 'error: first install refused: existing service nginx.service') return 'nginx_service'
  if (body.startsWith('error: first install refused: existing service ')) return body.includes('service cdnca-') ? 'existing_cdnca' : 'third_party_service'
  if (/^\[(?:不通过|FAIL)\] (?:操作系统：|Operating system: ).*(?:未适配的发行版|unsupported distribution)/.test(body)) return 'unsupported_os'
  if (/^\[(?:不通过|FAIL)\] (?:端口占用：|Ports: )/.test(body)) return 'port_conflict'
  if (/^\[(?:不通过|FAIL)\] /.test(body)) return 'preflight_failed'
  if (body.startsWith('error: unable to download a valid native node release') || body.startsWith('error: cannot download the Ed25519 tool matching this installer')) return 'download_failed'
  if (body.startsWith('error: native node signature or package validation failed')) return 'package_rejected'
}

function installerDetails(job: SSHInstallJob, withLog = false) {
  let failure = Object.hasOwn(failureCodes, job.failure_code) ? failureCodes[job.failure_code] : undefined
  let stage: string | undefined
  const log: string[] = []
  let preflight = false
  let existingNode = false
  for (let i = job.progress.length - 1; i >= 0; i--) {
    if (!withLog && (job.state === 'failed' ? failure : stage)) break
    const event = installerEvent(job.progress[i])
    if (!event) continue
    if (event === 'existing_cdnca') existingNode = true
    if (withLog && log.length < 8 && log[0] !== event) log.unshift(event)
    if (event.startsWith('stage:')) stage ??= `details.stages.${event.slice(6)}`
    else if (event === 'downloading') stage ??= 'details.downloading'
    else if (event === 'preflight_failed') preflight = true
    else if (event !== 'install_failed' && Object.hasOwn(failureEvents, event)) failure ??= failureEvents[event]
  }
  return { stage, log, existingNode, failure: failure ?? failureEvents[preflight ? 'preflight_failed' : 'install_failed'] }
}

const hasDetails = (job: SSHInstallJob) => job.state === 'failed'

// SSHInstallJobsTable lists install jobs with their host key and progress;
// extraAction adds a per-row action (batch retry).
export function SSHInstallJobsTable({ jobs, acting, onAct, extraAction }: {
  jobs: SSHInstallJob[]
  acting: string[]
  onAct: (job: SSHInstallJob, action: 'confirm' | 'cancel') => void
  extraAction?: (job: SSHInstallJob) => ReactNode
}) {
  const { t } = useTranslation('nodeSSHInstall')
  const [selectedID, setSelectedID] = useState<string | null>(null)
  const [message, messageContext] = useFeedbackMessage()
  const selected = jobs.find((job) => job.id === selectedID && hasDetails(job))
  const details = selected && installerDetails(selected, true)
  const log = details?.log.map(event => event.startsWith('stage:') ? t(`details.stages.${event.slice(6)}`) : t(`details.events.${event}`)) ?? []
  const copy = async () => {
    if (!details) return
    // Keep host, login, fingerprints, raw output and shell commands out of the clipboard.
    const lines = [t(`details.commands.${details.failure[2]}`), t(details.failure[0]), t(details.failure[1]), ...log]
    if (details.stage && !log.includes(t(details.stage))) lines.unshift(t(details.stage))
    try {
      await navigator.clipboard.writeText(lines.join('\n'))
      message.success(t('details.copied'))
    } catch {
      message.error(t('details.copyFailed'))
    }
  }
  const close = () => setSelectedID(null)
  return <div className="node-ssh-jobs">
    {messageContext}
    <Table<SSHInstallJob> rowKey="id" size="small" pagination={false} dataSource={jobs} scroll={{ x: 720 }} columns={[
        { title: t('columns.host'), width: 150, render: (_, job) => `${job.host}:${job.port}` },
        { title: t('columns.state'), width: 110, render: (_, job) => notServing(job)
          ? <Tag color={job.failure_code === 'installed_pending_ticket' || job.failure_code === 'installed_pending_initialization' ? 'warning' : 'error'}>{t(`states.${job.failure_code}`)}</Tag>
          : <Tag color={stateColors[job.state]}>{t(`states.${job.state}`)}</Tag> },
        { title: t('columns.hostKey'), width: 220, render: (_, job) => <code>{job.host_key_sha256 || '-'}</code> },
        { title: t('columns.detail'), render: (_, job) => {
          if (job.failure_code !== 'install_failed' && Object.hasOwn(nodeSSHInstallMessages['zh-CN'].failures, job.failure_code)) return t(`failures.${job.failure_code}`)
          if (hasDetails(job)) return t(installerDetails(job).failure[0])
          const progress = installerDetails(job).stage
          return progress ? t(progress) : null
        } },
        { title: t('columns.actions'), width: 190, fixed: 'right', render: (_, job) => <Space wrap>
          {hasDetails(job) ? <Button size="small" onClick={() => setSelectedID(job.id)}>{t('details.view')}</Button> : null}
          {job.state === 'awaiting_host_key'
            ? <Button size="small" type="primary" loading={acting.includes(job.id)} onClick={() => onAct(job, 'confirm')}>{t('actions.confirm')}</Button> : null}
          {['awaiting_host_key', 'pending', 'running'].includes(job.state)
            ? <Button size="small" danger disabled={acting.includes(job.id)} onClick={() => onAct(job, 'cancel')}>{t('actions.cancel')}</Button> : null}
          {extraAction?.(job)}
        </Space> },
      ]} />
    <Modal centered open={!!selected} title={t('details.title')} onCancel={close} destroyOnHidden
      classNames={{ body: 'node-ssh-install-details-body' }}
      footer={<Space wrap><Button onClick={copy}>{t('details.copy')}</Button><Button type="primary" onClick={close}>{t('details.close')}</Button></Space>}>
      {selected && details ? <dl className="node-ssh-install-details">
        <dt>{t('columns.host')}</dt><dd>{selected.host}:{selected.port}</dd>
        {details.stage ? <><dt>{t('details.stage')}</dt><dd>{t(details.stage)}</dd></> : null}
        <dt>{t('details.command')}</dt><dd>{t(`details.commands.${details.failure[2]}`)}</dd>
        <dt>{t('details.reason')}</dt><dd><strong>{t(details.failure[0])}</strong></dd>
        <dt>{t('details.next')}</dt><dd>{t(details.failure[1])}</dd>
        {details.existingNode ? <><dt>{t('details.migration')}</dt><dd>
          <div>{t('details.check')}</div>
          <div>{t('details.reinstall')}</div>
          <div>{t('details.migrationNext')}</div>
          <details><summary>{t('details.uninstall')}</summary>{t('details.uninstallNote')} <code>sudo /usr/libexec/cdnca-edge-agent/uninstall.sh</code></details>
        </dd></> : null}
        {log.length ? <><dt>{t('details.log')}</dt><dd><ul>{log.map((line, index) => <li key={index}>{line}</li>)}</ul></dd></> : null}
      </dl> : null}
    </Modal>
  </div>
}
