import { webcrypto } from 'node:crypto'

import { ApiError } from './auth'
import { nativeControlUpgradesApi, nativeUpgradeInProgress, previewNativeUpgradeBundle, restartFailure } from './controlUpgrades.native'
import { nativeBundleFixture, nativePublicationFixture, nativeStatusFixture } from './controlUpgrades.native.fixtures'

const metadata = { requestId: 'request-1', idempotencyKey: 'upgrade-1' }
const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status })
const sha256 = async (value: string) => Array.from(new Uint8Array(await webcrypto.subtle.digest('SHA-256', new TextEncoder().encode(value))), (byte) => byte.toString(16).padStart(2, '0')).join('')

beforeEach(() => { vi.stubGlobal('crypto', webcrypto) })
afterEach(() => { vi.unstubAllGlobals() })

describe('native control upgrade contract', () => {
  it('reads the no-store native status with no guessed revision', async () => {
    const status = nativeStatusFixture()
    const fetch = vi.spyOn(globalThis, 'fetch').mockResolvedValue(json(status))
    expect(await nativeControlUpgradesApi.status('token')).toEqual(status)
    expect(fetch).toHaveBeenCalledWith('/v1/admin/control-upgrade-plan', expect.objectContaining({
      cache: 'no-store', headers: expect.objectContaining({ Authorization: 'Bearer token' }),
    }))
  })

  it.each([Number.MAX_SAFE_INTEGER + 1, -1, 0.5, '0'])('rejects unsafe publication revision %s', async (publication_revision) => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ ...nativeStatusFixture(), publication_revision }))
    await expect(nativeControlUpgradesApi.status('token')).rejects.toMatchObject({ code: 'invalid_response' })
  })

  // upgrade-ui #3：最近一次版本变化与没有当前计划时的最近服务日志。
  it('accepts the current release change and last service logs, rejecting malformed ones', async () => {
    const release = { version: '1.0.38', method: 'outside_console', changed_at: '2026-12-02T19:45:00.123456789Z', previous_version: '1.0.37' }
    const programs = [{ unit: 'cdnca-control-api.service', captured_at: 1780000000, trigger: 'run_completed', lines: ['ready'] }]
    const runLog = (extra: object) => ({ schema: 'cdnca.native-control-upgrade-runlog/v1', observed_at: new Date().toISOString(), state: 'unavailable', run_log: null, ...extra })
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(json({ ...nativeStatusFixture(), current_release: release }))
      .mockResolvedValueOnce(json({ ...nativeStatusFixture(), current_release: { ...release, method: 'guessed' } }))
      .mockResolvedValueOnce(json({ ...nativeStatusFixture(), current_release: { ...release, path: '/data' } }))
      .mockResolvedValueOnce(json(runLog({ programs })))
      .mockResolvedValueOnce(json(runLog({ programs: [{ ...programs[0], pid: 1 }] })))
    expect((await nativeControlUpgradesApi.status('token')).current_release).toEqual(release)
    for (let attempt = 0; attempt < 2; attempt += 1) {
      await expect(nativeControlUpgradesApi.status('token')).rejects.toMatchObject({ code: 'invalid_response' })
    }
    expect((await nativeControlUpgradesApi.runLog('token')).programs).toEqual(programs)
    await expect(nativeControlUpgradesApi.runLog('token')).rejects.toMatchObject({ code: 'invalid_response' })
  })

  it('tells a running upgrade and its restart failures apart', () => {
    const publication = { ...nativePublicationFixture(), published_at: 1_800_000_000 }
    const now = 1_800_000_060_000
    const status = (execution: object, current = '1.0.0') => ({ ...nativeStatusFixture(), publication_revision: 1, publication,
      execution: { state: 'unavailable' as const, phase: null, receipt: null, ...execution }, current_release: { version: current } })
    expect(nativeUpgradeInProgress(status({ state: 'running', phase: 'activated' }) as never, now)).toBe(true)
    expect(nativeUpgradeInProgress(status({}) as never, now)).toBe(true)
    expect(nativeUpgradeInProgress(status({}, '1.1.0') as never, now)).toBe(false)
    expect(nativeUpgradeInProgress(status({}) as never, now + 3 * 60 * 60 * 1000)).toBe(false)
    expect(nativeUpgradeInProgress(nativeStatusFixture(), now)).toBe(false)
    expect(restartFailure(new ApiError('down', 0, 'network_error'))).toBe(true)
    expect(restartFailure(new ApiError('bad gateway', 502, 'http_502'))).toBe(true)
    expect(restartFailure(new ApiError('draining', 503, 'control_upgrade_draining'))).toBe(true)
    expect(restartFailure(new ApiError('contract', 502, 'invalid_response'))).toBe(false)
    expect(restartFailure(new ApiError('denied', 403, 'permission_denied'))).toBe(false)
    expect(restartFailure(new ApiError('internal', 500, 'internal_error'))).toBe(false)
  })

  it('accepts the runner history journal and rejects malformed entries', async () => {
    const publication = nativePublicationFixture()
    const running = (history: unknown) => ({ ...nativeStatusFixture(), publication_revision: 1, publication,
      execution: { state: 'running', phase: 'drained', receipt: null, history } })
    const history = [{ phase: 'verified', at: 1780000001 }, { phase: 'drained', at: 1780000002 }]
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(json(running(history)))
      .mockResolvedValueOnce(json(running([{ phase: 'unknown_phase', at: 1780000001 }])))
      .mockResolvedValueOnce(json(running([{ phase: 'verified', at: 1780000001, pid: 1 }])))
      .mockResolvedValueOnce(json(running([{ phase: 'failed', at: 1780000001, error_code: 'Bad Code' }])))
    expect((await nativeControlUpgradesApi.status('token')).execution.history).toEqual(history)
    for (let attempt = 0; attempt < 3; attempt += 1) {
      await expect(nativeControlUpgradesApi.status('token')).rejects.toMatchObject({ code: 'invalid_response' })
    }
  })

  it('accepts database migration checkpoints and evidence, rejecting malformed migration records', async () => {
    const publication = nativePublicationFixture()
    const migration = { applied: ['284_node_delete_cascade'], migrated: true, backup_path: '/var/lib/cdnca-upgrade/database-backups/p.dump',
      backup_bytes: 5944315, backup_sha256: 'a'.repeat(64), backup_ms: 900, migrate_ms: 120 }
    const running = (entry: unknown) => ({ ...nativeStatusFixture(), publication_revision: 1, publication,
      execution: { state: 'running', phase: 'database_migrated', receipt: null, history: [entry] } })
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(json(running({ phase: 'database_migrated', at: 1780000001, migration })))
      .mockResolvedValueOnce(json(running({ phase: 'database_migrated', at: 1780000001, migration: { ...migration, applied: ['bad name'] } })))
      .mockResolvedValueOnce(json(running({ phase: 'database_migrated', at: 1780000001, migration: { ...migration, password: 'x' } })))
      .mockResolvedValueOnce(json(running({ phase: 'database_migrated', at: 1780000001, migration: { ...migration, backup_bytes: -1 } })))
    expect((await nativeControlUpgradesApi.status('token')).execution.history?.[0].migration).toEqual(migration)
    for (let attempt = 0; attempt < 3; attempt += 1) {
      await expect(nativeControlUpgradesApi.status('token')).rejects.toMatchObject({ code: 'invalid_response' })
    }
  })

  it('rejects state/receipt mismatches rather than reporting execution success', async () => {
    const publication = nativePublicationFixture()
    const value = {
      ...nativeStatusFixture(), publication_revision: 1, publication,
      execution: { state: 'completed', phase: 'completed', receipt: {
        id: 'receipt-1', plan_id: publication.plan_id, bundle_sha256: 'c'.repeat(64), sequence: 5,
        target: 'native-standalone', current_version: '1.0.0', target_version: '1.1.0', result: 'applied', completed_at: 1780000001,
      } },
    }
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(json(value))
    await expect(nativeControlUpgradesApi.status('token')).rejects.toMatchObject({ code: 'invalid_response' })
  })

  it('rejects unexpected response fields and a ready runtime with an unknown reason', async () => {
    const fetch = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(json({ ...nativeStatusFixture(), pid: 123 }))
      .mockResolvedValueOnce(json({ ...nativeStatusFixture(), runtime: { ready: true, reason: 'new_state' } }))
    await expect(nativeControlUpgradesApi.status('token')).rejects.toMatchObject({ code: 'invalid_response' })
    await expect(nativeControlUpgradesApi.status('token')).rejects.toMatchObject({ code: 'invalid_response' })
    expect(fetch).toHaveBeenCalledTimes(2)
  })

  it.each(['applied', 'rolled_back', 'failed'] as const)('accepts only the matching terminal %s receipt', async (result) => {
    const publication = nativePublicationFixture()
    const status = { ...nativeStatusFixture(), publication_revision: 1, publication,
      execution: { state: 'completed', phase: result === 'applied' ? 'completed' : result, receipt: {
        id: `${publication.plan_id}:5`, plan_id: publication.plan_id, bundle_sha256: publication.bundle_sha256,
        sequence: publication.release_sequence, target: 'native-standalone', current_version: publication.current_version,
        target_version: publication.target_version, result, completed_at: 1780000001,
      } } }
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(json(status))
    expect(await nativeControlUpgradesApi.status('token')).toEqual(status)
  })

  it.each([
    { state: 'completed', phase: 'completed', receipt: null },
    { state: 'running', phase: 'completed', receipt: null },
    { state: 'not_started', phase: 'verified', receipt: null },
    { state: 'unavailable', phase: 'verified', receipt: null },
  ])('rejects contradictory execution facts %j', async (execution) => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ ...nativeStatusFixture(), publication_revision: 1, publication: nativePublicationFixture(), execution }))
    await expect(nativeControlUpgradesApi.status('token')).rejects.toMatchObject({ code: 'invalid_response' })
  })

  it('rejects mismatched publication revisions and unrenderable receipt timestamps', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(json({ ...nativeStatusFixture(), publication_revision: 1 }))
      .mockResolvedValueOnce(json({ ...nativeStatusFixture(), publication_revision: 1, publication: { ...nativePublicationFixture(), published_at: Number.MAX_SAFE_INTEGER } }))
    await expect(nativeControlUpgradesApi.status('token')).rejects.toMatchObject({ code: 'invalid_response' })
    await expect(nativeControlUpgradesApi.status('token')).rejects.toMatchObject({ code: 'invalid_response' })
  })

  it.each(['2026-10-08T12:00:00', '2026-10-08', 'not-a-date'])('rejects non-RFC3339 observation time %s', async (observed_at) => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ ...nativeStatusFixture(), observed_at }))
    await expect(nativeControlUpgradesApi.status('token')).rejects.toMatchObject({ code: 'invalid_response' })
  })

  it('only previews allowlisted unsigned facts without exposing download URLs or signatures', () => {
    const preview = previewNativeUpgradeBundle(JSON.stringify(nativeBundleFixture()))
    expect(preview).toMatchObject({ currentVersion: '1.0.0', targetVersion: '1.1.0', releaseSequence: 5, channelRevision: 3 })
    expect(JSON.stringify(preview)).not.toMatch(/DO-NOT-DISPLAY|download_url|signature/)
  })

  it.each(['null', '{}', '{invalid', JSON.stringify({ ...nativeBundleFixture(), algorithm: 'none' })])('rejects malformed unsigned input %s', (input) => {
    expect(() => previewNativeUpgradeBundle(input)).toThrow()
  })

  it('rejects oversized and unsafe-number uploads before a request', async () => {
    const bundle = nativeBundleFixture()
    bundle.bundle.channel_revision = Number.MAX_SAFE_INTEGER + 1
    const fetch = vi.spyOn(globalThis, 'fetch')
    await expect(nativeControlUpgradesApi.publish('token', { rawJSON: JSON.stringify(bundle), expectedRevision: 0, metadata })).rejects.toMatchObject({ code: 'invalid_request' })
    expect(() => previewNativeUpgradeBundle(' '.repeat(262145))).toThrow()
    expect(fetch).not.toHaveBeenCalled()
  })

  it.each([200, 201])('publishes the unchanged uploaded bytes and checks the actual receipt at HTTP %s', async (status) => {
    const rawJSON = `${JSON.stringify(nativeBundleFixture(), null, 2)}\n`
    const receipt = { ...nativePublicationFixture(), bundle_sha256: await sha256(rawJSON), idempotency_sha256: await sha256(metadata.idempotencyKey) }
    const fetch = vi.spyOn(globalThis, 'fetch').mockResolvedValue(json(receipt, status))
    expect(await nativeControlUpgradesApi.publish('token', { rawJSON, expectedRevision: 0, metadata })).toEqual(receipt)
    expect(fetch).toHaveBeenCalledWith('/v1/admin/control-upgrade-plan', expect.objectContaining({
      method: 'POST', body: rawJSON, headers: expect.objectContaining({
        'If-Match': '"0"', 'Idempotency-Key': 'upgrade-1', 'X-Request-ID': 'request-1',
      }),
    }))
  })

  it('rejects a successful HTTP receipt for a different request', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(json(nativePublicationFixture(), 201))
    await expect(nativeControlUpgradesApi.publish('token', { rawJSON: JSON.stringify(nativeBundleFixture()), expectedRevision: 0, metadata })).rejects.toMatchObject({ code: 'invalid_response' })
  })

  it.each(['expected_revision', 'request_id', 'plan_id', 'target_digest', 'release_sequence'] as const)('rejects a receipt with a changed %s', async (field) => {
    const rawJSON = JSON.stringify(nativeBundleFixture())
    const receipt = { ...nativePublicationFixture(), bundle_sha256: await sha256(rawJSON), idempotency_sha256: await sha256(metadata.idempotencyKey) }
    Object.assign(receipt, { [field]: typeof receipt[field] === 'number' ? 2 : 'other' })
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(json(receipt, 201))
    await expect(nativeControlUpgradesApi.publish('token', { rawJSON, expectedRevision: 0, metadata })).rejects.toMatchObject({ code: 'invalid_response' })
  })

  it('parses the version list and sends the chosen artifact to /issue', async () => {
    const item = { artifact_id: '00000000-0000-4000-8000-0000000000a1', version: '1.0.36', release_notes: 'n', published_at: 1780000000,
      operation: 'upgrade', control_schema_head: 300, channel_target: true, pinned: false, selectable: true, reason: '' }
    const options = { schema: 'cdnca.native-control-upgrade-options/v1', observed_at: '2026-10-17T00:00:00Z',
      options: { current_version: '1.0.35', current_schema_head: 299, target_mode: 'follow_channel', items: [item] } }
    const fetch = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(json(options))
      .mockResolvedValueOnce(json({ ...options, options: { ...options.options, items: [{ ...item, selectable: true, reason: 'x' }] } }))
      // The removed "license service cannot list" shape is not a valid answer.
      .mockResolvedValueOnce(json({ ...options, supported: false, options: null }))
      .mockResolvedValueOnce(json({ error: { code: 'upgrade_options_unavailable' } }, 503))
      .mockResolvedValueOnce(json(nativePublicationFixture(), 201))
      .mockResolvedValueOnce(json(nativePublicationFixture(), 201))
    expect((await nativeControlUpgradesApi.options('token')).options.items).toEqual([item])
    await expect(nativeControlUpgradesApi.options('token')).rejects.toMatchObject({ code: 'invalid_response' })
    await expect(nativeControlUpgradesApi.options('token')).rejects.toMatchObject({ code: 'invalid_response' })
    await expect(nativeControlUpgradesApi.options('token')).rejects.toMatchObject({ status: 503 })
    expect(fetch).toHaveBeenNthCalledWith(1, '/v1/admin/control-upgrade-plan/options', expect.anything())
    await nativeControlUpgradesApi.issue('token', 'key-1', item.artifact_id)
    expect(fetch.mock.calls[4][1]).toMatchObject({ method: 'POST', body: JSON.stringify({ requested_artifact_id: item.artifact_id }) })
    await nativeControlUpgradesApi.issue('token', 'key-2')
    expect(fetch.mock.calls[5][1]).toMatchObject({ body: '{}' })
    await expect(nativeControlUpgradesApi.issue('token', 'key-3', 'not-a-uuid')).rejects.toMatchObject({ code: 'invalid_request' })
    expect(fetch).toHaveBeenCalledTimes(6)
  })

  // an unconfirmed current schema head is null with a reason.
  it('keeps an unconfirmed current schema head and its reason', async () => {
    const options = (current_schema_head: number | null, current_schema_head_reason?: unknown) => ({
      schema: 'cdnca.native-control-upgrade-options/v1', observed_at: '2026-11-23T00:00:00Z',
      options: { current_version: '1.0.35', current_schema_head, ...(current_schema_head_reason === undefined ? {} : { current_schema_head_reason }),
        target_mode: 'follow_channel', items: [] } })
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(json(options(null, 'current_artifact_unregistered')))
      .mockResolvedValueOnce(json(options(692)))
      .mockResolvedValueOnce(json(options(692, 'current_artifact_unregistered')))
      .mockResolvedValueOnce(json(options(null, 'Bad Reason')))
    expect((await nativeControlUpgradesApi.options('token')).options).toMatchObject({
      current_schema_head: null, current_schema_head_reason: 'current_artifact_unregistered' })
    const confirmed = (await nativeControlUpgradesApi.options('token')).options
    expect(confirmed.current_schema_head).toBe(692)
    expect(confirmed).not.toHaveProperty('current_schema_head_reason')
    await expect(nativeControlUpgradesApi.options('token')).rejects.toMatchObject({ code: 'invalid_response' })
    await expect(nativeControlUpgradesApi.options('token')).rejects.toMatchObject({ code: 'invalid_response' })
  })

  it('keeps the reason_code of a refused issue', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(new Response(JSON.stringify({
      error: { code: 'upgrade_target_blocked', reason_code: 'same_version', request_id: 'r' } }), { status: 409 }))
    await expect(nativeControlUpgradesApi.issue('token', 'issue-1')).rejects.toMatchObject({
      status: 409, code: 'upgrade_target_blocked', reasonCode: 'same_version' })
  })
})
