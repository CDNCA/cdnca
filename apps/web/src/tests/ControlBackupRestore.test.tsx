import { act, fireEvent, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'

import { controlBackupApi, type ControlBackupStatus } from '../api/controlBackup'
import { changeLocale } from '../i18n'
import ControlBackupPanel from '../pages/ControlBackupPanel'
import { renderWithProviders } from '../test/render'

const fingerprint = 'SHA256:' + 'A'.repeat(43)
const ids = ['20261017T030000Z-abcdefgh', '20261017T040000Z-ijklmnop']
const bundles = ids.map((backup_id) => ({
  backup_id, reason: 'manual' as const, created_at: '2026-10-17T03:00:05Z', version: '1.0.67',
  schema_version: 302, bytes: 100, signer_fingerprint: fingerprint, signature_ok: true, components: ['config'],
}))
function commands(index: number) {
  const bundle = bundles[index]
  const path = `/var/lib/cdnca-control-backup/bundles/${bundle.backup_id}`
  return { ...bundle, commands: [
    '# do not display untrusted server notes',
    `/root/control-api native-backup restore --bundle ${path} --recovery-kit /root/cdnca-recovery-kit.json --signer ${fingerprint}`,
    `/data/cdnca-native-root/cdnca/current/bin/control-api native-backup verify-migration --bundle ${path} --wait-nodes 10m`,
  ] }
}
let status: ControlBackupStatus
beforeEach(async () => {
  await changeLocale('zh-CN')
  status = {
    keys_ready: true, signer_fingerprint: fingerprint, recipient: 'fixture', agent_installed: true, migration_ready: true,
    freeze: null, runs: [], bundles, settings: {
      schedule: { enabled: false, weekdays: [1], hour: 1, minute: 0 }, keep_local: 7, keep_remote: 7, targets: [], revision: 'r1',
    },
  }
  vi.spyOn(controlBackupApi, 'status').mockImplementation(async () => status)
})
afterEach(() => vi.restoreAllMocks())

async function open(canManage = true, frozen = false) {
  renderWithProviders(<ControlBackupPanel accessToken="fixture" canManage={canManage} frozen={frozen} />)
  await screen.findByText(ids[0])
  return ids.map((id) => within(screen.getByText(id).closest('tr')!).getByRole('button', { name: /^恢复/ }))
}

it('opens immediately once, ignores double clicks and drops a late answer after selecting another backup', async () => {
  let resolve!: (value: ReturnType<typeof commands>) => void
  const restore = vi.spyOn(controlBackupApi, 'restoreCommands')
    .mockImplementationOnce(() => new Promise((done) => { resolve = done })).mockResolvedValueOnce(commands(1))
  const [first, second] = await open()
  fireEvent.click(first)
  fireEvent.click(first)
  fireEvent.click(second)
  expect(restore).toHaveBeenCalledTimes(1)
  expect(screen.getByRole('button', { name: '立即备份' })).toBeDisabled()
  fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: /close|关闭/i }))
  fireEvent.click(second)
  await screen.findByText(commands(1).commands[1])
  await act(async () => resolve(commands(0)))
  expect(restore).toHaveBeenCalledTimes(2)
  const dialog = screen.getByRole('dialog')
  expect(dialog).not.toHaveTextContent(ids[0])
  expect(dialog).not.toHaveTextContent('untrusted')
  expect(dialog.querySelectorAll('pre')).toHaveLength(2)
  expect(within(dialog).getByText(/切换.*DNS.*核验/)).toBeInTheDocument()
})

it.each(['wrong ID', 'wrong signer', 'wrong schema', 'unexpected command', 'obsolete command'])('refuses %s and permits a manual retry', async (problem) => {
  const bad = commands(0)
  if (problem === 'wrong ID') bad.backup_id = ids[1]
  if (problem === 'wrong signer') bad.signer_fingerprint = 'SHA256:' + 'B'.repeat(43)
  if (problem === 'wrong schema') bad.schema_version++
  if (problem === 'unexpected command') bad.commands.push('unexpected')
  if (problem === 'obsolete command') bad.commands[1] = 'control-api native-backup restore --bundle x'
  const restore = vi.spyOn(controlBackupApi, 'restoreCommands').mockResolvedValueOnce(bad).mockResolvedValueOnce(commands(0))
  const [first] = await open(false)
  expect(screen.getByRole('button', { name: '立即备份' })).toBeDisabled()
  fireEvent.click(first)
  await screen.findByText(/恢复指令与备份信息不符/)
  expect(screen.getByRole('dialog').querySelector('pre')).toBeNull()
  expect(restore).toHaveBeenCalledTimes(1)
  fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: '重试' }))
  await screen.findByText(commands(0).commands[1])
})

it('invalidates open instructions on a signature change and blocks unsigned backups', async () => {
  const restore = vi.spyOn(controlBackupApi, 'restoreCommands').mockResolvedValue(commands(0))
  const [first] = await open()
  fireEvent.click(first)
  await screen.findByText(commands(0).commands[1])
  status = { ...status, bundles: bundles.map((bundle) => ({ ...bundle, signature_ok: false })) }
  fireEvent.click(screen.getByRole('button', { name: '刷新' }))
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
  fireEvent.click(first)
  expect(restore).toHaveBeenCalledTimes(1)
})

it('does not offer restore commands through the frozen console', async () => {
  const restore = vi.spyOn(controlBackupApi, 'restoreCommands')
  const [first] = await open(true, true)
  expect(first).toBeDisabled()
  fireEvent.click(first)
  expect(restore).not.toHaveBeenCalled()
})

it.each(['queued', 'running'] as const)('disables backup, restore, delete and migration while a backup is %s', async (state) => {
  status = { ...status, runs: [{
    id: '20261017T050000Z-qrstuvwx', kind: 'backup', reason: 'manual', state,
    requested_at: '2026-10-17T05:00:00Z', log: [],
  }] }
  const [first] = await open()
  expect(screen.getByRole('button', { name: '立即备份' })).toBeDisabled()
  expect(first).toBeDisabled()
  expect(within(screen.getByText(ids[0]).closest('tr')!).getByRole('button', { name: '删除' })).toBeDisabled()
  expect(screen.getByRole('button', { name: '开始迁移' })).toBeDisabled()
})

it('does not reuse a fingerprint or confirmation after a port change', async () => {
  await open()
  const pin = screen.getByLabelText('主机指纹')
  const confirm = screen.getByLabelText('输入新主控地址确认')
  fireEvent.change(screen.getByLabelText('新主控 IP 或域名'), { target: { value: 'new.example.com' } })
  fireEvent.change(pin, { target: { value: fingerprint } })
  fireEvent.change(confirm, { target: { value: 'new.example.com' } })
  fireEvent.change(screen.getByLabelText('SSH 端口'), { target: { value: '2222' } })
  expect(pin).toHaveValue('')
  expect(confirm).toHaveValue('')
})
