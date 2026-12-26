import { useEffect, useId, useState, type KeyboardEvent } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useInfiniteQuery, useMutation, useQueries, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  App as AntApp,
  Alert,
  Button,
  Descriptions,
  Drawer,
  Input,
  Modal,
  Result,
  Space,
  Tag,
  type TableColumnsType,
} from 'antd'
import { CircleCheck, CircleX, FileText, RefreshCw, UploadCloud } from 'lucide-react'
import type { TFunction } from 'i18next'
import { useTranslation } from 'react-i18next'

import { ApiError } from '../api/auth'
import {
  controlUpgradesApi,
  maintenanceUpgradeReasons,
  type MaintenanceUpgradeCandidate,
  type MaintenanceUpgradeNode,
  createControlUpgradeRequestMetadata,
  type ControlUpgradeNodeState,
  type ControlUpgradePlanState,
  type ControlUpgradePreparation,
  type ControlUpgradeRequestMetadata,
  type ControlUpgradeRolloutDetail,
} from '../api/controlUpgrades'
import { nodesApi, type NodeInventoryItem } from '../api/nodes'
import { useSessionStore } from '../auth/session'
import { DataState } from '../components/DataState'
import { formatDateTime, formatNumber } from '../i18n/formatters'
import ControlUpgradesNative from './ControlUpgradesPage.native'
import { sessionOwner } from './controlUpgradeSession'
import NodeInstallCommand from './NodeInstallCommand'
import NodeInstallPorts from './NodeInstallPorts'
import type { CommandGateway } from './nodeInstallNetwork'
import ControlBackupPanel from './ControlBackupPanel'
import ControlDBPoolPanel from './ControlDBPoolPanel'
import NodeGatewayAddressPanel from './NodeGatewayAddressPanel'
import { nativeControlUpgradesApi, nativeUpgradeInProgress, restartFailure, type NativeCurrentRelease } from '../api/controlUpgrades.native'
import UpgradeLogModal, { type UpgradeLogStatus } from './UpgradeLogModal'
import { masterProgramLogLines, masterRunLogLines, masterUpgradeLogLines, nodePreparationLogLines, nodeUpgradeLogLines, planReasonText, rolloutVersionText } from './controlUpgradeLogs'
import { runLogMessage } from '../i18n/controlUpgradeRunLog'
import { maintenanceUpgradeCandidateHint, maintenanceUpgradeFormat, maintenanceUpgradeMessage, maintenanceUpgradeReasonMessage, maintenanceUpgradeRuntimeHint, autoStartFailureMessage, preparationFailureMessage } from '../i18n/maintenanceUpgrade'
import './ControlUpgradesPage.css'
import { AdvancedFilters, FeedbackWhen, OutcomeUnknown, Table } from '@cdnca/ui'
import { useNamedRowSelection } from '../components/namedRowSelection'

// A node upgrade is one rollout plan with fixed safe defaults: the selected
// nodes, the first selected node as the only canary, one node per batch and
// automatic rollback. Without planID the attempt creates the plan, which is
// prepared in the background (license grant, package download) and started by
// the server once ready (start_when_ready); with planID it starts that queued plan.
interface UpgradeAttempt {
  nodeIDs: string[]
  createMetadata: ControlUpgradeRequestMetadata
  startMetadata: ControlUpgradeRequestMetadata
  planID?: string
}

// Recent rollout plans read to project node upgrade progress.
const rolloutFactsPageSize = 10
// How often an open node log reads its plan (and the plans) while the upgrade runs.
const nodeLogPollInterval = 2500
const nodePageSizes = [10, 20, 50, 100]
const preparingKeys = {
  queued: 'nodeUpgradePreparing_queued', issuing: 'nodeUpgradePreparing_issuing', downloading: 'nodeUpgradePreparing_downloading',
  finalizing: 'nodeUpgradePreparing_finalizing', starting: 'nodeUpgradePreparing_starting', done: 'nodeUpgradePreparing_starting',
} as const
const activeRolloutStates = new Set<ControlUpgradePlanState>(['queued', 'canary', 'running', 'paused', 'rolling_back'])

type NodeRolloutStatus = 'waiting' | 'upgrading' | 'paused' | 'rollingBack' | 'failed' | 'rolledBack' | 'preparing' | 'prepareFailed'

function nodeRolloutStatus(plan: ControlUpgradeRolloutDetail, state: ControlUpgradeNodeState): NodeRolloutStatus | undefined {
  if (activeRolloutStates.has(plan.state)) {
    if (state === 'pending') return 'waiting'
    if (state === 'dispatched') return plan.state === 'rolling_back' ? 'rollingBack' : plan.state === 'paused' ? 'paused' : 'upgrading'
  }
  if (state === 'failed') return 'failed'
  if (state === 'rolled_back') return 'rolledBack'
  return undefined
}

function hasPermission(permission: string): boolean {
  const principal = useSessionStore.getState().principal
  return principal?.scope_kind === 'platform' &&
    (principal.permissions.includes(permission) || principal.permissions.includes('platform.admin'))
}

function unknownOutcome(error: unknown): boolean {
  return !(error instanceof ApiError) || error.code === 'network_error' || error.code === 'invalid_response' ||
    error.status === 0 || error.status === 408 || error.status === 429 || error.status >= 500
}

function compareMaintenanceNodeID(left: NodeInventoryItem, right: NodeInventoryItem): number {
  const a = BigInt(left.display_id)
  const b = BigInt(right.display_id)
  return a < b ? -1 : a > b ? 1 : 0
}

function errorText(error: unknown, operation: 'read' | 'write', t: TFunction<'controlUpgrades'>, preparing: string): string {
  if (!(error instanceof ApiError)) return t('errors.requestFailed')
  if (error.code === 'control_upgrade_rollout_preparing') return preparing
  const known = new Set([
    'invalid_request', 'invalid_idempotency_key', 'permission_denied', 'forbidden',
    'control_upgrade_rollout_not_found', 'rollout_not_found', 'node_not_found', 'idempotency_conflict',
    'revision_conflict', 'rollout_revision_conflict', 'control_upgrade_rollout_invalid_transition',
    'rollout_transition_invalid', 'control_upgrade_rollout_blocked', 'rollout_blocked', 'control_upgrade_rollout_nodes_started',
    'control_upgrade_cohort_incompatible', 'cohort_incompatible', 'control_upgrade_grant_invalid',
    'control_upgrade_execution_invalid', 'control_upgrade_artifact_invalid', 'control_upgrade_artifact_unavailable',
    'control_upgrade_license_outcome_unknown',
    'upgrade_license_outcome_unknown', 'control_upgrade_license_unavailable',
    'control_upgrade_runtime_unavailable', 'control_upgrade_resource_unavailable',
    'control_upgrade_unavailable', 'invalid_response', 'network_error',
  ])
  const key = known.has(error.code) ? `errors.codes.${error.code}` : 'errors.requestFailed'
  const message = t(key, { operation })
  return error.requestId ? t('errors.withRequestId', { message, requestId: error.requestId }) : message
}

// 节点设置：fix-nodegw「更换主控连接地址」（签名指令经网关下发，节点探测成功才切换）；
// 其他设置只给网关管理、节点列表两个入口，不提供草稿表单或灰按钮。
function MaintenanceActionsPanel({ accessToken, canManage, canNodeRead, canNodeManage }: {
  accessToken: string
  canManage: boolean
  canNodeRead: boolean
  canNodeManage: boolean
}) {
  const { i18n } = useTranslation()
  const mt = (key: Parameters<typeof maintenanceUpgradeMessage>[1]) => maintenanceUpgradeMessage(i18n.resolvedLanguage ?? 'zh-CN', key)

  // fix-maintui: backup/migration on top; node connection below on the same main column + side column grid.
  return <div className="maintenance-action-panel" aria-labelledby="control-backup-title">
    <ControlBackupPanel accessToken={accessToken} canManage={canManage} />

    <section className="maintenance-node-settings" aria-labelledby="node-settings-title">
      <div className="maintenance-section-heading">
        <div>
          <h2 id="node-settings-title">{mt('nodeSettingsTitle')}</h2>
          <p>{mt('nodeSettingsDescription')}</p>
        </div>
      </div>
      <div className={`control-backup-layout${canNodeRead ? '' : ' is-single'}`}>
        {canNodeRead && <div className="control-backup-main">
          <div className="control-backup-card">
            <NodeGatewayAddressPanel accessToken={accessToken} canRead={canNodeRead} canManage={canNodeManage} />
          </div>
        </div>}
        <aside className="control-backup-side">
          <div className="control-backup-card maintenance-node-settings-card">
            <h3>{mt('nodeSettingsUnavailableTitle')}</h3>
            <div className="maintenance-operation-actions maintenance-settings-actions">
              <Button href="/dashboard/sys/gateways">{mt('nodeSettingsGateways')}</Button>
              <Button href="/dashboard/node/list">{mt('nodeSettingsNodeList')}</Button>
            </div>
          </div>
        </aside>
      </div>
    </section>
  </div>
}

type MaintenanceTab = 'system' | 'maintenance'
const maintenanceTabs: MaintenanceTab[] = ['system', 'maintenance']

function MaintenanceOverview({
  accessToken,
  ownerKey,
  canNodeRead,
  canNodeManage,
  canManage,
}: {
  accessToken: string
  ownerKey: string
  canNodeRead: boolean
  canNodeManage: boolean
  canManage: boolean
}) {
  const { i18n } = useTranslation()
  const { t } = useTranslation('controlUpgrades')
  const { message } = AntApp.useApp()
  const namedRows = useNamedRowSelection()
  const [selectedNodeIDs, setSelectedNodeIDs] = useState<string[]>([])
  const [installGateway, setInstallGateway] = useState<CommandGateway>('pending')
  const mt = (key: Parameters<typeof maintenanceUpgradeMessage>[1]) => maintenanceUpgradeMessage(i18n.resolvedLanguage ?? 'zh-CN', key)
  const reasonText = (reason: string) => maintenanceUpgradeReasonMessage(i18n.resolvedLanguage ?? 'zh-CN', reason)
  const queryClient = useQueryClient()
  // ?tab=maintenance 直达维护操作（系统设置「数据备份」链接到这里）。
  const [searchParams, setSearchParams] = useSearchParams()
  const [activeTab, setActiveTabState] = useState<MaintenanceTab>(searchParams.get('tab') === 'maintenance' ? 'maintenance' : 'system')
  const tabsID = useId()
  const tabID = (tab: MaintenanceTab) => `${tabsID}-${tab}-tab`
  const panelID = (tab: MaintenanceTab) => `${tabsID}-${tab}-panel`
  // The selected tab is kept in ?tab= so a reload or shared link opens it again.
  const setActiveTab = (tab: MaintenanceTab) => {
    setActiveTabState(tab)
    setSearchParams((params) => {
      const next = new URLSearchParams(params)
      if (tab === 'maintenance') next.set('tab', 'maintenance')
      else next.delete('tab')
      return next
    }, { replace: true })
  }
  // WAI-ARIA tabs: Left/Right move and wrap, Home/End jump; focus follows the selection.
  const onTabKeyDown = (event: KeyboardEvent<HTMLButtonElement>) => {
    const index = maintenanceTabs.indexOf(activeTab)
    const next = event.key === 'ArrowRight' ? maintenanceTabs[(index + 1) % maintenanceTabs.length]
      : event.key === 'ArrowLeft' ? maintenanceTabs[(index - 1 + maintenanceTabs.length) % maintenanceTabs.length]
        : event.key === 'Home' ? maintenanceTabs[0] : event.key === 'End' ? maintenanceTabs[maintenanceTabs.length - 1] : undefined
    if (!next) return
    event.preventDefault()
    setActiveTab(next)
    document.getElementById(tabID(next))?.focus()
  }
  // Once opened, the maintenance panel stays mounted (hidden) so switching tabs
  // keeps unsaved backup settings.
  const [maintenanceOpened, setMaintenanceOpened] = useState(false)
  if (activeTab === 'maintenance' && !maintenanceOpened) setMaintenanceOpened(true)
  const [buildDetailsOpen, setBuildDetailsOpen] = useState(false)
  const [masterLogOpen, setMasterLogOpen] = useState(false)
  // The node log dialog stays on the plan it opened with (planID, adopted once the
  // node has one), so a plan finishing or a newer one does not clear the log.
  const [nodeLog, setNodeLog] = useState<{ nodeID: string; planID?: string } | null>(null)
  // The master upgrade's native status (the runner's checkpoint journal) is
  // read all along, so a running upgrade is known while its restart of
  // control-api and nginx fails the other reads; often while it runs or its
  // log dialog is open.
  const masterLogQuery = useQuery({
    queryKey: ['native-control-upgrade-status', ownerKey],
    queryFn: () => nativeControlUpgradesApi.status(accessToken),
    enabled: canManage,
    refetchInterval: (query) => masterLogOpen || nativeUpgradeInProgress(query.state.data) ? 5000
      : query.state.error instanceof ApiError && query.state.error.status === 404 ? false : 30000,
    retry: false, gcTime: 0,
  })
  const upgradeActive = nativeUpgradeInProgress(masterLogQuery.data)
  const controlQuery = useQuery({
    queryKey: ['maintenance-upgrade-status', ownerKey],
    queryFn: () => controlUpgradesApi.maintenanceStatus(accessToken),
    refetchInterval: upgradeActive ? 5000 : 30000,
    retry: false,
  })
  const nodeQuery = useInfiniteQuery({
    queryKey: ['maintenance-node-inventory', ownerKey],
    queryFn: ({ pageParam }) => nodesApi.list(accessToken, { limit: 100, cursor: pageParam }),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last, _pages, _lastParam, pageParams) =>
      last.next_cursor && !pageParams.includes(last.next_cursor) ? last.next_cursor : undefined,
    enabled: canNodeRead,
    // A read failed by the upgrade's restart is read again once services are back.
    refetchInterval: (query) => upgradeActive && query.state.status === 'error' ? 5000 : false,
    retry: false,
  })
  const nodeStatusQueries = useQueries({
    queries: [...new Map((nodeQuery.data?.pages ?? []).map((page) => {
      const ids = page.items.map((node) => node.id).sort()
      return [ids.join(','), ids]
    })).values()].filter((ids) => ids.length > 0).map((ids) => ({
      queryKey: ['maintenance-node-upgrade-status', ownerKey, ids],
      queryFn: () => controlUpgradesApi.maintenanceStatus(accessToken, ids),
      enabled: canNodeRead,
      refetchInterval: upgradeActive ? 5000 : 30000,
      retry: false,
    })),
  })
  // Node upgrade progress comes from the real rollout plans. A node is described
  // by its newest plan, so every recent plan up to the oldest one still active
  // or with a failed/rolled-back node is read in detail (a newer completed plan
  // hides an older failure); older plans cannot change any node's status.
  // Creates still preparing (or failed) come with the list and describe their
  // nodes until a newer plan does.
  const rolloutQuery = useQuery({
    queryKey: ['maintenance-node-rollouts', ownerKey],
    queryFn: async () => {
      const list = await controlUpgradesApi.list(accessToken, { page: 1, pageSize: rolloutFactsPageSize })
      const shown = list.data.map((plan, index) =>
        activeRolloutStates.has(plan.state) || plan.failed_nodes > 0 || plan.rolled_back_nodes > 0 ? index : -1)
      const relevant = list.data.slice(0, Math.max(-1, ...shown) + 1)
      const plans = await Promise.all(relevant.map(async (plan) => (await controlUpgradesApi.detail(accessToken, plan.id)).data))
      return { plans, preparations: list.preparations }
    },
    enabled: canNodeRead,
    // With a node log open the plans are read as often as the log, so a new plan is followed at once.
    refetchInterval: (query) => query.state.data?.plans.some((plan) => activeRolloutStates.has(plan.state)) ||
      query.state.data?.preparations.some((item) => item.state === 'preparing') ? nodeLog ? nodeLogPollInterval : 5000 : 30000,
    retry: false,
  })
  const nodeLogPlanID = nodeLog?.planID
  const nodeLogQuery = useQuery({
    queryKey: ['maintenance-node-upgrade-log', ownerKey, nodeLogPlanID],
    queryFn: async () => (await controlUpgradesApi.detail(accessToken, nodeLogPlanID!)).data,
    enabled: canNodeRead && Boolean(nodeLogPlanID),
    refetchInterval: (query) => query.state.data && !activeRolloutStates.has(query.state.data.state) ? false : nodeLogPollInterval,
    retry: false, gcTime: 0,
  })
  // The runner's step-by-step log. While this run has none yet ("unavailable")
  // the checkpoint timeline above is shown; a failed read is a read failure.
  const masterRunLogQuery = useQuery({
    queryKey: ['maintenance-master-upgrade-run-log', ownerKey],
    queryFn: () => nativeControlUpgradesApi.runLog(accessToken),
    enabled: canManage && masterLogOpen,
    refetchInterval: masterLogOpen ? 5000 : false,
    retry: false, gcTime: 0,
  })
  // While an upgrade runs, a read failed by its restart of control-api and
  // nginx is the restart: shown as such and retried by the polls, never as an error.
  const restartQuiet = (query: { isError: boolean; error: unknown }) => upgradeActive && query.isError && restartFailure(query.error)
  const masterLogError = (error: Error | null) => error && !(upgradeActive && restartFailure(error))
    ? mt(error instanceof ApiError && error.status === 403 ? 'logPermissionDenied' : 'logLoadFailed') : undefined
  const language = i18n.resolvedLanguage ?? 'zh-CN'
  const rl = (key: string, values?: Record<string, string | number>) => runLogMessage(language, key, values) ?? key
  // The running version's latest change, for a log without a console upgrade run.
  const releaseChangeText = (release?: NativeCurrentRelease) => {
    if (!release) return undefined
    const parts = [rl('releaseVersion', { version: release.version })]
    if (release.changed_at) parts.push(rl('releaseChangedAt', { time: formatDateTime(release.changed_at, language) }))
    if (release.method) parts.push(rl(`releaseMethod_${release.method}`))
    if (release.previous_version) parts.push(rl('releasePrevious', { version: release.previous_version }))
    return rl('releaseChange', { details: parts.join(rl('releaseJoin')) })
  }
  const masterLogSections = () => {
    const status = masterLogQuery.data && !masterLogQuery.isError ? masterLogQuery.data : undefined
    const runLog = masterRunLogQuery.data?.state === 'available' ? masterRunLogQuery.data.run_log : null
    // The phase records stand in only for a run log the API reports as not
    // (yet) available, never for a failed read (shown as the dialog error).
    const unavailable = masterRunLogQuery.data?.state === 'unavailable' && !masterRunLogQuery.isError
    const history = status && unavailable ? masterUpgradeLogLines(status, mt) : []
    // Without a run of this publication: the latest version change and the service logs captured last.
    const noRun = Boolean(status && unavailable && history.length === 0)
    const programs = !runLog && unavailable ? masterRunLogQuery.data?.programs ?? [] : []
    return [
      { key: 'script' as const, label: rl('tabScript'), emptyText: rl(noRun && !upgradeActive ? 'scriptNoPlan' : 'scriptEmpty'),
        lines: runLog ? masterRunLogLines(runLog, language) : history,
        notice: !runLog && history.length > 0 ? rl('fallbackNotice') : noRun ? releaseChangeText(status?.current_release) : undefined },
      { key: 'program' as const, label: rl('tabProgram'), emptyText: rl('programEmpty'),
        lines: runLog ? masterProgramLogLines(runLog, language) : masterProgramLogLines({ programs }, language),
        notice: !runLog && programs.length > 0 ? rl('programsLastCaptured') : undefined },
    ]
  }
  const rolloutPlans = canNodeRead && !rolloutQuery.isError ? rolloutQuery.data?.plans : undefined
  // Plans are newest first, so the first plan naming a node describes it.
  const nodeRollouts = new Map<string, { plan: ControlUpgradeRolloutDetail; state: ControlUpgradeNodeState }>()
  for (const plan of rolloutPlans ?? []) {
    for (const node of plan.nodes) if (!nodeRollouts.has(node.node_id)) nodeRollouts.set(node.node_id, { plan, state: node.state })
  }
  // A preparation (newest first) describes a node unless a plan created after it does.
  const nodePreparations = new Map<string, ControlUpgradePreparation>()
  const listedPreparations = canNodeRead && !rolloutQuery.isError ? rolloutQuery.data?.preparations ?? [] : []
  for (const preparation of listedPreparations) {
    if (preparation.state === 'ready') continue
    for (const id of preparation.node_ids) {
      const plan = nodeRollouts.get(id)?.plan
      if (!nodePreparations.has(id) && (!plan || Date.parse(preparation.created_at) > Date.parse(plan.created_at))) {
        nodePreparations.set(id, preparation)
      }
    }
  }
  const nodeLogPlan = nodeLogPlanID
    ? nodeLogQuery.data ?? rolloutPlans?.find((plan) => plan.id === nodeLogPlanID) : undefined
  // The open log adopts the node's plan once it has one, and a newer plan (the node
  // upgraded again) when it appears; a plan finishing keeps its log.
  const latestNodePlan = nodeLog ? nodeRollouts.get(nodeLog.nodeID)?.plan : undefined
  useEffect(() => {
    if (!nodeLog || !latestNodePlan || latestNodePlan.id === nodeLog.planID) return
    if (!nodeLog.planID || (nodeLogPlan && Date.parse(latestNodePlan.created_at) > Date.parse(nodeLogPlan.created_at))) {
      setNodeLog({ nodeID: nodeLog.nodeID, planID: latestNodePlan.id })
    }
  }, [nodeLog, latestNodePlan, nodeLogPlan])
  // A create still preparing (or failed) newer than the shown plan is the node's
  // current upgrade: the log shows its steps until its plan exists.
  const nodeLogPreparation = nodeLog ? nodePreparations.get(nodeLog.nodeID) : undefined
  const nodeLogLines = () => {
    if (!nodeLog) return []
    if (nodeLogPreparation && (!nodeLogPlan || Date.parse(nodeLogPreparation.created_at) > Date.parse(nodeLogPlan.created_at))) {
      const step = nodeLogPreparation.state === 'failed'
        ? runLogMessage(language, 'nodeWithCause', { text: mt('nodeUpgradePrepareFailed'),
          cause: preparationFailureMessage(language, nodeLogPreparation.failure_code ?? 'internal_error', nodeLogPreparation.failure_reason) })!
        : mt(preparingKeys[nodeLogPreparation.phase])
      return nodePreparationLogLines(nodeLogPreparation, mt('logPrepareSubmitted'), step)
    }
    return nodeLogPlan ? nodeUpgradeLogLines(nodeLogPlan, nodeLog.nodeID, mt, language) : []
  }
  const rows = canNodeRead ? [...new Map((nodeQuery.data?.pages ?? []).flatMap((page) => page.items).map((node) => [node.id, node])).values()] : []
  const nodeStates = new Map((canNodeRead ? nodeStatusQueries : []).flatMap((query) => query.isError ? [] : query.data?.nodes ?? []).map((node) => [node.node_id, node]))
  const control = controlQuery.isError ? undefined : controlQuery.data?.control
  // Community installations have no signed lease. Keep other candidate and runtime errors visible.
  const noLease = control?.authorization.state === 'unavailable' && control.authorization.reason === 'entitlement_unavailable'
  const manualControl = noLease && control.candidate.reason === 'entitlement_unavailable'
  const nodeDownloads = controlQuery.isError ? undefined : controlQuery.data?.node_downloads
  const knownReasons = new Set<string>(maintenanceUpgradeReasons)
  const now = Date.now()
  const [, updateClock] = useState(0)
  const nextExpiry = Math.min(...[control?.candidate, ...[...nodeStates.values()].map((node) => node.candidate)]
    .map((candidate) => candidate?.expires_at ? Date.parse(candidate.expires_at) : Infinity)
    .filter((expiry) => expiry > now))
  useEffect(() => {
    if (!Number.isFinite(nextExpiry)) return
    const timer = window.setTimeout(() => updateClock((clock) => clock + 1), Math.min(nextExpiry - Date.now() + 1, 2147483647))
    return () => window.clearTimeout(timer)
  }, [nextExpiry])
  // A same-version re-release is "available" with reason rerelease_available.
  const rerelease = (candidate?: MaintenanceUpgradeCandidate) => candidate?.state === 'available' && candidate.reason === 'rerelease_available'
  const freshCandidate = (candidate?: MaintenanceUpgradeCandidate) => Boolean(candidate &&
    knownReasons.has(candidate.reason) && (rerelease(candidate) ||
      ({ available: 'upgrade_available', up_to_date: 'same_version', rollback_required: 'target_is_older', unavailable: '' })[candidate.state] === candidate.reason) &&
    candidate.expires_at && Date.parse(candidate.expires_at) > now)
  const nodeEligible = (node?: MaintenanceUpgradeNode) => Boolean(node && node.eligible && node.reason === 'eligible' &&
    node.runtime.ready && node.runtime.reason === 'ready' && freshCandidate(node.candidate) &&
    node.candidate.state === 'available' && node.current_version && (rerelease(node.candidate)
      ? node.current_version === node.candidate.version && (node.candidate.release_sequence ?? 0) > (node.current_release_sequence ?? Infinity)
      : node.current_version !== node.candidate.version))
  const canUpgradeText = (node: MaintenanceUpgradeNode) => rerelease(node.candidate)
    ? mt('canRerelease').replace('{from}', String(node.current_release_sequence)).replace('{to}', String(node.candidate.release_sequence))
    : mt('canUpgrade')
  // Running the fresh candidate's version is up to date; runner and
  // configuration facts stay in the hint and the version details.
  const controlUpToDate = Boolean(control && freshCandidate(control.candidate) && control.candidate.state === 'up_to_date' &&
    control.current_version && control.current_version === control.candidate.version)
  // The signed master upgrade is offered only when a fresh newer candidate exists.
  const controlUpgradeAvailable = Boolean(control && !controlQuery.isError && freshCandidate(control.candidate) &&
    control.candidate.state === 'available')
  // Runner states: ready; execution unavailable (up but refusing upgrades, with an
  // operator hint); otherwise unconfirmed, which keeps the compact generic text.
  const controlRuntimeHint = control && !(control.runtime.ready && control.runtime.reason === 'ready')
    ? maintenanceUpgradeRuntimeHint(language, control.runtime.reason) : undefined
  // The inline upgrade action already names the reason.
  const controlRuntimeReasonShown = Boolean(control && freshCandidate(control.candidate) && control.candidate.state === 'available')
  // The master log dialog's status area, shared by both tabs, uses the summary
  // card's runner state: unconfirmed, execution unavailable (reason and next
  // step), or ready.
  const restarting = [controlQuery, masterLogQuery, masterRunLogQuery, nodeQuery, rolloutQuery, ...nodeStatusQueries].some(restartQuiet)
  const masterLogStatus: UpgradeLogStatus = restarting
    ? { label: mt('status'), type: 'info', message: mt('upgradeRestarting') }
    : !control ? { label: mt('status'), type: 'warning', message: mt('statusUnavailable') }
    : control.runtime.ready && control.runtime.reason === 'ready'
      ? { label: mt('status'), type: 'success', message: reasonText('ready') }
      : { label: mt('status'), type: 'warning', message: reasonText(control.runtime.reason), description: controlRuntimeHint }
  const nodeUpToDate = (node?: MaintenanceUpgradeNode) => Boolean(node && ['eligible', 'same_version'].includes(node.reason) &&
    node.runtime.ready && node.runtime.reason === 'ready' && freshCandidate(node.candidate) &&
    node.candidate.state === 'up_to_date' && node.current_version && node.current_version === node.candidate.version)
  const candidateText = (candidate?: MaintenanceUpgradeCandidate) => {
    if (!candidate) return mt('pendingCheck')
    if (candidate.expires_at && Date.parse(candidate.expires_at) <= now) return reasonText('candidate_expired')
    if (!freshCandidate(candidate)) return reasonText(candidate.reason)
    return mt(candidate.state === 'up_to_date' ? 'latest' : candidate.state === 'rollback_required' ? 'rollbackRequired' : 'available')
  }
  const lastCursor = nodeQuery.data?.pages.at(-1)?.next_cursor
  const cursorRepeated = Boolean(lastCursor && nodeQuery.data?.pageParams.includes(lastCursor))
  // The whole inventory is read page by page, so the summary, the filter and the
  // batch upgrade cover every node.
  const { hasNextPage, isFetchingNextPage, isError: nodeListFailed, fetchNextPage } = nodeQuery
  useEffect(() => {
    if (hasNextPage && !isFetchingNextPage && !nodeListFailed) void fetchNextPage()
  }, [hasNextPage, isFetchingNextPage, nodeListFailed, fetchNextPage])
  // Name or address filter (part of either matches), applied by 查询 or Enter.
  const [nodeFilterDraft, setNodeFilterDraft] = useState('')
  const [nodeFilter, setNodeFilter] = useState('')
  const [nodePage, setNodePage] = useState(1)
  const [nodePageSize, setNodePageSize] = useState(20)
  const applyNodeFilter = (value: string) => {
    setNodeFilterDraft(value)
    setNodeFilter(value.trim().toLowerCase())
    setNodePage(1)
  }
  const shownRows = nodeFilter
    ? rows.filter((node) => [node.name, node.ipv4, node.ipv6].some((value) => value?.toLowerCase().includes(nodeFilter)))
    : rows
  const nodeTargetVersion = (candidate?: MaintenanceUpgradeCandidate) =>
    candidate?.reason === 'entitlement_unavailable' ? mt('noTargetVersion') : freshCandidate(candidate) ? candidate?.version : undefined
  const requiredVersions = new Set(rows.map((node) => nodeTargetVersion(nodeStates.get(node.id)?.candidate)))
  const requiredVersion = !rows.length || requiredVersions.has(undefined) || nodeQuery.hasNextPage || nodeQuery.isError || cursorRepeated
    ? mt('versionUnconfirmed') : requiredVersions.size === 1 ? [...requiredVersions][0] : mt('requiredVersionMixed')
  // Paused plans remain visible, but do not block a fresh eligible upgrade.
  const nodeInActiveRollout = (id: string) => {
    const rollout = nodeRollouts.get(id)
    return Boolean(rollout && rollout.plan.state !== 'paused' && activeRolloutStates.has(rollout.plan.state)) || nodePreparations.get(id)?.state === 'preparing'
  }
  const nodeUpgradable = (id: string) => Boolean(rolloutPlans) && nodeEligible(nodeStates.get(id)) && !nodeInActiveRollout(id)
  const refresh = () => Promise.all([
    controlQuery.refetch(),
    ...(canNodeRead ? [nodeQuery.refetch(), rolloutQuery.refetch(), queryClient.invalidateQueries({ queryKey: ['maintenance-node-upgrade-status', ownerKey] })] : []),
  ])
  const [confirmNodeIDs, setConfirmNodeIDs] = useState<string[] | null>(null)
  const [unknownAttempt, setUnknownAttempt] = useState<UpgradeAttempt | null>(null)
  const [upgradeError, setUpgradeError] = useState<unknown>(null)
  // With nothing selected the batch upgrade covers the nodes the filter shows.
  const upgradableNodeIDs = canNodeRead && canManage ? shownRows.map((n) => n.id).filter(nodeUpgradable) : []
  // Selected nodes (on any page, filtered out or not) are exactly what the batch upgrade takes.
  const batchUpgradeNodeIDs = selectedNodeIDs.length > 0 ? (canNodeRead && canManage ? selectedNodeIDs.filter(nodeUpgradable) : []) : upgradableNodeIDs
  const canUpgradeSelection = batchUpgradeNodeIDs.length > 0 && !unknownAttempt
  const upgradeMutation = useMutation({
    mutationFn: async (attempt: UpgradeAttempt) => {
      if (!accessToken || !hasPermission('control.upgrades.manage')) throw new ApiError('Permission changed', 403, 'permission_denied')
      if (!attempt.planID) {
        // The create returns at once; the plan is prepared in the background.
        await controlUpgradesApi.create(accessToken, {
          schema: 'cdnca.control-upgrade-rollout.create/v1',
          node_ids: [...attempt.nodeIDs].sort(),
          canary_node_ids: [attempt.nodeIDs[0]],
          batch_size: 1,
          automatic_rollback: true,
          start_when_ready: true,
        }, attempt.createMetadata)
        return
      }
      const plan = (await controlUpgradesApi.detail(accessToken, attempt.planID)).data
      if (plan.state !== 'queued') return
      await controlUpgradesApi.start(accessToken, plan.id, { expected_revision: plan.revision, reason: 'operator_upgrade' },
        attempt.startMetadata)
    },
    onSuccess: (_, attempt) => {
      setUnknownAttempt(null)
      setUpgradeError(null)
      setConfirmNodeIDs(null)
      message.success(mt(attempt.planID ? 'upgradeStarted' : 'upgradePreparing'))
      void refresh()
    },
    onError: (error, attempt) => {
      setUpgradeError(error)
      setConfirmNodeIDs(null)
      setUnknownAttempt(unknownOutcome(error) ? attempt : null)
      void refresh()
    },
  })
  // A plan created without its start (start refused or its outcome lost) stays queued; the same
  // attempt path reads it and starts it.
  const queuedPlan = (id: string) => {
    const rollout = nodeRollouts.get(id)
    return rollout?.plan.state === 'queued' ? rollout.plan : undefined
  }
  const startQueued = (id: string) => {
    const plan = queuedPlan(id)
    if (!canManage || !plan || unknownAttempt || upgradeMutation.isPending) return
    setUpgradeError(null)
    upgradeMutation.mutate({ nodeIDs: [id], planID: plan.id, createMetadata: createControlUpgradeRequestMetadata('create'),
      startMetadata: createControlUpgradeRequestMetadata('start') })
  }
  // A paused plan can be cancelled too while none of its nodes started installing.
  const pausedPlan = (id: string) => {
    const rollout = nodeRollouts.get(id)
    return rollout?.plan.state === 'paused' ? rollout.plan : undefined
  }
  // A queued plan that should not run is cancelled; the node is then free again.
  const [cancelAttempt, setCancelAttempt] = useState<{ plan: ControlUpgradeRolloutDetail; metadata: ControlUpgradeRequestMetadata } | null>(null)
  const cancelMutation = useMutation({
    mutationFn: async (attempt: { plan: ControlUpgradeRolloutDetail; metadata: ControlUpgradeRequestMetadata }) => {
      if (!accessToken || !hasPermission('control.upgrades.manage')) throw new ApiError('Permission changed', 403, 'permission_denied')
      return (await controlUpgradesApi.cancel(accessToken, attempt.plan.id,
        { expected_revision: attempt.plan.revision, reason: 'operator_requested' }, attempt.metadata)).data
    },
    onSuccess: () => {
      setCancelAttempt(null)
      setUpgradeError(null)
      message.success(mt('cancelQueuedDone'))
      void refresh()
    },
    onError: (error) => {
      setCancelAttempt(null)
      setUpgradeError(error)
      void refresh()
    },
  })
  const writeBusy = upgradeMutation.isPending || cancelMutation.isPending
  const openCancel = (id: string) => {
    const plan = queuedPlan(id) ?? pausedPlan(id)
    if (!canManage || !plan || unknownAttempt || writeBusy) return
    setUpgradeError(null)
    setCancelAttempt({ plan, metadata: createControlUpgradeRequestMetadata('cancel') })
  }
  const openUpgrade = (ids: string[]) => {
    if (!canManage || unknownAttempt || upgradeMutation.isPending || !ids.length) return
    setUpgradeError(null)
    setConfirmNodeIDs(ids)
  }
  const confirmVersions = new Set((confirmNodeIDs ?? []).map((id) => nodeStates.get(id)?.candidate.version))

  const rolloutStatus = (item: NodeInventoryItem): NodeRolloutStatus | undefined => {
    const preparation = nodePreparations.get(item.id)
    if (preparation?.state === 'preparing') return 'preparing'
    // Like a failed plan, a failed preparation no longer describes a node that is now current.
    if (preparation?.state === 'failed') return nodeUpToDate(nodeStates.get(item.id)) ? undefined : 'prepareFailed'
    const rollout = nodeRollouts.get(item.id)
    const status = rollout ? nodeRolloutStatus(rollout.plan, rollout.state) : undefined
    // A finished plan's failure no longer describes a node that is now current.
    return status && (activeRolloutStates.has(rollout!.plan.state) || !nodeUpToDate(nodeStates.get(item.id))) ? status : undefined
  }
  const rolloutStatusKeys = {
    waiting: 'nodeUpgradeWaiting', upgrading: 'nodeUpgrading', paused: 'nodeUpgradePaused',
    rollingBack: 'nodeUpgradeRollingBack', failed: 'nodeUpgradeFailed', rolledBack: 'nodeUpgradeRolledBack',
    prepareFailed: 'nodeUpgradePrepareFailed',
  } as const
  const rolloutStatusColors: Record<NodeRolloutStatus, string> = {
    waiting: 'processing', upgrading: 'processing', rollingBack: 'processing', paused: 'warning', failed: 'error', rolledBack: 'warning',
    preparing: 'processing', prepareFailed: 'error',
  }
  const maintenanceNodeStatus = (item: NodeInventoryItem) => {
    const node = nodeStates.get(item.id)
    const rollout = rolloutStatus(item)
    if (rollout === 'preparing') return mt(preparingKeys[nodePreparations.get(item.id)!.phase])
    if (rollout) return mt(rolloutStatusKeys[rollout])
    if (node && ['node_disabled', 'node_offline', 'node_capability_unavailable', 'version_unavailable'].includes(node.reason)) {
      return reasonText(node.reason)
    }
    if (node?.candidate.reason === 'entitlement_unavailable') return mt('noOnlineUpgrade')
    return nodeUpToDate(node) ? mt('noUpgrade') : nodeEligible(node) ? canUpgradeText(node!) :
      !node ? mt('nodeStatusUnavailable') : !freshCandidate(node.candidate) ? candidateText(node.candidate) :
        node.candidate.state === 'rollback_required' ? mt('rollbackRequired') :
          !node.runtime.ready || node.runtime.reason !== 'ready' ? reasonText(node.runtime.reason) : node.reason === 'eligible' ? candidateText(node.candidate) : reasonText(node.reason)
  }
  const statusCollator = new Intl.Collator(i18n.resolvedLanguage ?? 'zh-CN')
  const nodeColumns: TableColumnsType<NodeInventoryItem> = [
    { title: mt('nodeID'), dataIndex: 'display_id', width: '10%', sorter: compareMaintenanceNodeID, render: (value: string, item) => value || item.id },
    { title: mt('nodeName'), dataIndex: 'name', width: '14%' },
    { title: mt('nodeIP'), key: 'ip', width: '14%', render: (_, item) => <span className="maintenance-node-ip">
      {[item.ipv4, item.ipv6].filter(Boolean).map((address) => <span key={address}>{address}</span>)}</span> },
    { title: mt('currentVersion'), key: 'current_version', width: '11%', render: (_, item) => <strong>{nodeStates.get(item.id)?.current_version ?? mt('versionUnconfirmed')}</strong> },
    { title: mt('requiredVersion'), key: 'required_version', width: '11%', render: (_, item) => {
      const candidate = nodeStates.get(item.id)?.candidate
      return <strong>{nodeTargetVersion(candidate) ?? mt('versionUnconfirmed')}</strong>
    } },
    { title: mt('status'), key: 'status', width: '20%', sorter: (left, right) => statusCollator.compare(maintenanceNodeStatus(left), maintenanceNodeStatus(right)),
      render: (_, item) => {
        const rollout = rolloutStatus(item)
        const node = nodeStates.get(item.id)
        const current = !rollout && nodeUpToDate(node)
        const tag = <Tag color={rollout ? rolloutStatusColors[rollout] : nodeEligible(node) ? 'warning' : undefined}
          className={current ? 'maintenance-current-status' : undefined}
          icon={current ? <CircleCheck size={12} aria-hidden="true" /> : undefined}>{maintenanceNodeStatus(item)}</Tag>
        const failed = rollout === 'prepareFailed' ? nodePreparations.get(item.id) : undefined
        if (failed) return <>{tag}<span className="maintenance-candidate-hint">{preparationFailureMessage(language, failed.failure_code!, failed.failure_reason)}</span></>
        // A queued plan the server did not start after its preparation says why.
        const queued = queuedPlan(item.id)
        const unstarted = queued && listedPreparations.find((preparation) => preparation.plan_id === queued.id && preparation.start_failure_code)
        if (unstarted) return <>{tag}<span className="maintenance-candidate-hint">{autoStartFailureMessage(language, unstarted.start_failure_code!, unstarted.failure_reason)}</span></>
        // A plan control paused because its node never reported says so (node_unreported).
        const pausedReason = rollout === 'paused' ? nodeRollouts.get(item.id)!.plan.events.filter((event) => event.to === 'paused').at(-1)?.reason : undefined
        if (pausedReason && planReasonText(pausedReason, language) !== pausedReason) return <>{tag}<span className="maintenance-candidate-hint">{planReasonText(pausedReason, language)}</span></>
        // Nodes that cannot take a same-version re-release yet get a one-line note.
        return current && node?.current_release_sequence === undefined
          ? <>{tag}<span className="maintenance-candidate-hint">{mt('rereleaseManualOnce')}</span></> : tag
      } },
    { title: mt('action'), key: 'actions', width: '15%', render: (_, item) => <Space size={4} wrap={false}>
      <Button type="link" size="small" className="maintenance-row-action" icon={<FileText size={14} />} onClick={() => setNodeLog({ nodeID: item.id, planID: nodeRollouts.get(item.id)?.plan.id })}>{mt('logs')}</Button>
      {queuedPlan(item.id)
        ? <>
          <Button type="link" size="small" icon={<UploadCloud size={14} />} title={mt('startQueuedHint')} loading={upgradeMutation.isPending && upgradeMutation.variables?.planID === queuedPlan(item.id)?.id}
            onClick={() => startQueued(item.id)} disabled={!canManage || Boolean(unknownAttempt) || writeBusy}>{mt('startQueued')}</Button>
          <Button type="link" size="small" danger icon={<CircleX size={14} />} title={mt('cancelQueuedHint')}
            onClick={() => openCancel(item.id)} disabled={!canManage || Boolean(unknownAttempt) || writeBusy}>{mt('cancelQueued')}</Button>
        </>
        : pausedPlan(item.id)
          ? <>
            <Button type="link" size="small" icon={<UploadCloud size={14} />} onClick={() => openUpgrade([item.id])}
              disabled={!canManage || Boolean(unknownAttempt) || !nodeUpgradable(item.id)}>{mt('upgrade')}</Button>
            <Button type="link" size="small" danger icon={<CircleX size={14} />} title={mt('cancelPausedHint')}
              onClick={() => openCancel(item.id)} disabled={!canManage || Boolean(unknownAttempt) || writeBusy}>{mt('cancelQueued')}</Button>
          </>
          : rolloutStatus(item) === 'prepareFailed'
            ? <Button type="link" size="small" icon={<RefreshCw size={14} />} title={mt('retryPrepareHint')}
              onClick={() => openUpgrade(nodePreparations.get(item.id)!.node_ids.filter(nodeUpgradable))}
              disabled={!canManage || Boolean(unknownAttempt) || !nodeUpgradable(item.id)}>{mt('retryPrepare')}</Button>
            : <Button type="link" size="small" icon={<UploadCloud size={14} />} onClick={() => openUpgrade([item.id])} disabled={!canManage || Boolean(unknownAttempt) || !nodeUpgradable(item.id)}>{mt('upgrade')}</Button>}
    </Space> },
  ]

  return <section className="maintenance-overview" aria-label={mt('typeLabel')}>
    <div className="maintenance-overview-tabs" role="tablist" aria-label={mt('typeLabel')}>
      {maintenanceTabs.map((tab) => <button key={tab} type="button" role="tab" id={tabID(tab)} aria-controls={panelID(tab)}
        aria-selected={activeTab === tab} tabIndex={activeTab === tab ? 0 : -1} className={activeTab === tab ? 'is-active' : ''}
        onClick={() => setActiveTab(tab)} onKeyDown={onTabKeyDown}>{mt(tab)}</button>)}
    </div>
    <div role="tabpanel" id={panelID('maintenance')} aria-labelledby={tabID('maintenance')} hidden={activeTab !== 'maintenance'}>
      {maintenanceOpened ? <MaintenanceActionsPanel accessToken={accessToken} canManage={canManage} canNodeRead={canNodeRead} canNodeManage={canNodeManage} /> : null}</div>
    <div role="tabpanel" id={panelID('system')} aria-labelledby={tabID('system')} hidden={activeTab === 'maintenance'}>{activeTab === 'maintenance' ? null : <>
      <section className="maintenance-card control-upgrade-summary" aria-labelledby="maintenance-overview-title">
        <div className="maintenance-section-heading"><div><h2 id="maintenance-overview-title">{mt('controlTitle')}</h2></div><Button disabled={!canManage} title={canManage ? undefined : mt('logPermissionDenied')} className="maintenance-view-logs" icon={<FileText size={14} />} onClick={() => { setMasterLogOpen(true); void masterLogQuery.refetch() }}>{mt('viewLogs')}</Button></div>
        <div className="maintenance-stat-grid">
          <div><span>{mt('currentVersion')}</span><button type="button" className="maintenance-version-value" aria-label={mt('versionDetails')} disabled={!control} onClick={() => setBuildDetailsOpen(true)}><strong>{control?.current_version ?? mt('versionUnconfirmed')}</strong></button></div>
          <div><span>{mt('latestVersion')}</span>{manualControl
            ? <a href="https://github.com/CDNCA/cdnca/releases/latest" target="_blank" rel="noopener noreferrer">{mt('communityReleases')}</a>
            : <strong>{freshCandidate(control?.candidate) ? control?.candidate.version : mt('versionUnconfirmed')}</strong>}</div>
          <div><span>{mt('versionUpgrade')}</span><Tag color={freshCandidate(control?.candidate) && control?.candidate.state === 'available' ? 'warning' : undefined}
            className={controlUpToDate ? 'maintenance-current-status' : undefined}
            icon={controlUpToDate ? <CircleCheck size={12} aria-hidden="true" /> : undefined}>{restartQuiet(controlQuery) ? mt('upgradeRestarting') : controlQuery.isError
              ? mt(controlQuery.error instanceof ApiError && controlQuery.error.status === 403 ? 'statusPermissionDenied' : 'statusLoadFailed')
              : !control ? mt('pendingCheck') : manualControl ? mt('manualUpgrade') : !freshCandidate(control.candidate) ? candidateText(control.candidate)
                : controlUpToDate ? mt('latest') : control.candidate.state === 'up_to_date'
                  ? controlRuntimeHint ? reasonText(control.runtime.reason) : mt('reasonUnknown') : candidateText(control.candidate)}</Tag>
            {manualControl ? <span className="maintenance-candidate-hint">{mt('manualUpgradeHint')}
              <a href="https://github.com/CDNCA/cdnca/blob/main/docs/installation-guide.md#16-升级主控" target="_blank" rel="noopener noreferrer">{mt('upgradeGuide')}</a></span>
              : control && !controlQuery.isError && !freshCandidate(control.candidate)
              ? <span className="maintenance-candidate-hint">{maintenanceUpgradeCandidateHint(language, control.candidate.expires_at && Date.parse(control.candidate.expires_at) <= now ? 'candidate_expired' : control.candidate.reason)}</span> : null}
            {control && controlRuntimeHint ? <span className="maintenance-candidate-hint">
              {controlRuntimeReasonShown ? null : <><span>{reasonText(control.runtime.reason)}</span><br /></>}{controlRuntimeHint}</span> : null}
            {restarting && !restartQuiet(controlQuery) ? <span className="maintenance-candidate-hint">{mt('upgradeRestarting')}</span> : null}
            {controlUpgradeAvailable ? <ControlUpgradesNative variant="inline" /> : null}</div>
        </div>
      </section>
      <ControlDBPoolPanel accessToken={accessToken} restartingText={upgradeActive ? mt('upgradeRestarting') : undefined} />
      <section className="maintenance-card node-upgrade-section" aria-labelledby="node-upgrade-title">
        <div className="maintenance-section-heading"><div><h2 id="node-upgrade-title">{mt('nodeTitle')}</h2></div><Space><Button type="primary" icon={<UploadCloud size={15} />} disabled={!canUpgradeSelection} onClick={() => openUpgrade(batchUpgradeNodeIDs)}>{selectedNodeIDs.length ? `${mt('upgradeNodes')}（${selectedNodeIDs.length}）` : mt('upgradeNodes')}</Button><Button icon={<RefreshCw size={15} />} loading={controlQuery.isFetching || nodeQuery.isFetching || rolloutQuery.isFetching || nodeStatusQueries.some((query) => query.isFetching)} onClick={() => void refresh()}>{mt('refresh')}</Button></Space></div>
        <div className="maintenance-pills" aria-label={mt('nodeVersionSummary')}><span>{mt('requiredVersion')} <strong>{requiredVersion}</strong></span><span>{mt(nodeQuery.hasNextPage || cursorRepeated || nodeQuery.isError ? 'loadedNodes' : 'nodeCount')} <strong>{canNodeRead && nodeQuery.data ? formatNumber(rows.length, i18n.resolvedLanguage) : mt('nodeCountUnavailable')}</strong></span></div>
        {!canNodeRead ? <Alert type="info" showIcon message={mt('noNodePermission')} /> : null}
        {nodeQuery.error && !restartQuiet(nodeQuery) ? <FeedbackWhen title={mt('nodeLoadFailed')} /> : null}
        {nodeStatusQueries.some((query) => query.isError && !restartQuiet(query)) ? <FeedbackWhen title={mt('nodeStatusLoadFailed')} /> : null}
        {cursorRepeated ? <Alert type="error" showIcon message={mt('nodeCursorRepeated')} /> : null}
        {canNodeRead && rolloutQuery.isError && !restartQuiet(rolloutQuery) ? <FeedbackWhen title={mt('nodeRolloutLoadFailed')} /> : null}
        {unknownAttempt ? <OutcomeUnknown title={mt('upgradeOutcomeUnknown')} detail={upgradeError ? errorText(upgradeError, 'write', t, mt('upgradePreparingConflict')) : undefined} action={<Space wrap>
            <Button size="small" type="primary" loading={upgradeMutation.isPending} onClick={() => upgradeMutation.mutate(unknownAttempt)}>{t('actions.retrySameRequest')}</Button>
            <Button size="small" onClick={() => { setUnknownAttempt(null); setUpgradeError(null); void refresh() }}>{t('actions.closeAndRefresh')}</Button>
          </Space>} className="maintenance-write-result" /> : upgradeError ? <FeedbackWhen title={errorText(upgradeError, 'write', t, mt('upgradePreparingConflict'))} /> : null}
        {canNodeRead ? <AdvancedFilters className="maintenance-node-filters" items={[]}
          primary={<Input allowClear aria-label={mt('nodeFilterLabel')} placeholder={mt('nodeFilterPlaceholder')} value={nodeFilterDraft}
            onChange={(event) => { setNodeFilterDraft(event.target.value); if (!event.target.value) applyNodeFilter('') }}
            onPressEnter={() => applyNodeFilter(nodeFilterDraft)} />}
          onQuery={() => applyNodeFilter(nodeFilterDraft)} onReset={() => applyNodeFilter('')}
          onClearAdvanced={() => undefined} onRemove={() => undefined} /> : null}
        <div className="maintenance-node-table"><Table<NodeInventoryItem> rowKey="id" size="small" tableLayout="fixed" columns={nodeColumns} dataSource={shownRows} loading={canNodeRead && nodeQuery.isPending} locale={{ emptyText: nodeQuery.isError ? <DataState status="error" message={mt('nodeLoadFailed')} onRetry={() => void nodeQuery.refetch()} /> : mt(nodeFilter ? 'noFilteredNodes' : 'noNodes') }}
          rowSelection={canNodeRead ? namedRows<NodeInventoryItem>({ columnWidth: '5%', preserveSelectedRowKeys: true, selectedRowKeys: selectedNodeIDs, onChange: (keys) => setSelectedNodeIDs(keys.map(String)) }, (item) => item.name, mt('nodeSelectionScope')) : undefined}
          pagination={{ current: nodePage, pageSize: nodePageSize, pageSizeOptions: nodePageSizes, showSizeChanger: true,
            showTotal: (count) => maintenanceUpgradeFormat(language, 'nodeTotal', { count }),
            onChange: (page, size) => { setNodePage(size === nodePageSize ? page : 1); setNodePageSize(size) } }}
          scroll={{ x: 1100 }} /></div>
        {canNodeRead && canNodeManage ? <div className="maintenance-node-footer"><a href="/dashboard/node/list">{mt('installNewNode')}</a></div> : null}
      </section>
      <UpgradeLogModal title={mt('masterLogTitle')} open={masterLogOpen} contentLabel={mt('logContent')} refreshLabel={mt('logRefresh')}
        copyLabel={rl('copy')} copiedLabel={rl('copied')} copyFailedLabel={rl('copyFailed')}
        loading={masterLogQuery.isFetching || masterRunLogQuery.isFetching}
        onRefresh={() => { void masterLogQuery.refetch(); void masterRunLogQuery.refetch() }} onClose={() => setMasterLogOpen(false)}
        error={masterLogError(masterLogQuery.isError ? masterLogQuery.error : masterRunLogQuery.isError ? masterRunLogQuery.error : null)}
        sections={masterLogSections()} status={masterLogStatus} />
      <UpgradeLogModal title={mt('nodeLogTitle')} open={nodeLog !== null} contentLabel={mt('logContent')} refreshLabel={mt('logRefresh')}
        copyLabel={rl('copy')} copiedLabel={rl('copied')} copyFailedLabel={rl('copyFailed')}
        loading={rolloutQuery.isFetching || nodeLogQuery.isFetching}
        onRefresh={() => { void rolloutQuery.refetch(); if (nodeLogPlanID) void nodeLogQuery.refetch() }} onClose={() => setNodeLog(null)}
        error={(rolloutQuery.isError && !nodeLogPlan) || (nodeLogQuery.isError && !nodeLogQuery.data) ? mt('logLoadFailed') : undefined}
        sections={[
          { key: 'script', label: rl('tabScript'), emptyText: mt('logEmpty'),
            lines: nodeLogLines() },
          { key: 'program', label: rl('tabProgram'), emptyText: rl('nodeProgramEmpty'), lines: [] },
        ]} />
      <Modal title={mt('upgradeConfirmTitle')} open={Boolean(confirmNodeIDs)} okText={mt('upgradeConfirm')} cancelText={mt('upgradeCancel')}
        confirmLoading={upgradeMutation.isPending} maskClosable={!upgradeMutation.isPending} closable={!upgradeMutation.isPending}
        onCancel={() => { if (!upgradeMutation.isPending) setConfirmNodeIDs(null) }}
        onOk={() => {
          if (!confirmNodeIDs || upgradeMutation.isPending) return
          upgradeMutation.mutate({ nodeIDs: confirmNodeIDs, createMetadata: createControlUpgradeRequestMetadata('create'),
            startMetadata: createControlUpgradeRequestMetadata('start') })
        }} destroyOnHidden>
        <p>{mt('upgradeConfirmMessage')}</p>
        <Descriptions size="small" column={1} items={[
          { key: 'nodes', label: mt('upgradeConfirmNodes'), children: (confirmNodeIDs ?? []).map((id) => rows.find((node) => node.id === id)?.name ?? id).join('、') },
          { key: 'version', label: mt('requiredVersion'), children: confirmVersions.size === 1 ? [...confirmVersions][0] : mt('requiredVersionMixed') },
        ]} />
        <p className="maintenance-command-note">{mt('upgradeConfirmNote')}</p>
      </Modal>
      <Modal title={mt('cancelQueuedTitle')} open={Boolean(cancelAttempt)} okText={mt('cancelQueuedConfirm')} cancelText={mt('cancelQueuedKeep')}
        okButtonProps={{ danger: true }} confirmLoading={cancelMutation.isPending} maskClosable={!cancelMutation.isPending}
        closable={!cancelMutation.isPending} onCancel={() => { if (!cancelMutation.isPending) setCancelAttempt(null) }}
        onOk={() => { if (cancelAttempt && !cancelMutation.isPending) cancelMutation.mutate(cancelAttempt) }} destroyOnHidden>
        <p>{mt(cancelAttempt?.plan.state === 'paused' ? 'cancelPausedMessage' : 'cancelQueuedMessage')}</p>
        <Descriptions size="small" column={1} items={[
          { key: 'version', label: mt('requiredVersion'), children: cancelAttempt ? rolloutVersionText(cancelAttempt.plan, mt) : null },
        ]} />
      </Modal>
      <section className="maintenance-card node-install-section" aria-labelledby="node-install-title">
        <div className="maintenance-section-heading"><div><h2 id="node-install-title">{mt('installTitle')}</h2><p>{mt('installDescription')}</p></div></div>
        {canNodeManage ? <><NodeInstallPorts gateway={installGateway} /><NodeInstallCommand onGateway={setInstallGateway} getAccessToken={() => useSessionStore.getState().accessToken}
          errorText={(error) => mt(error.status === 403 ? 'installTokenPermissionDenied' : 'installTokenError')} /></>
          : <Alert type="info" showIcon message={mt('installTokenPermissionDenied')} />}
      </section>
    </>}</div>
    <Drawer title={mt('versionDetails')} open={buildDetailsOpen} width={640} onClose={() => setBuildDetailsOpen(false)} destroyOnHidden>
      <Descriptions size="small" column={1} className="maintenance-build-facts" items={[
        { key: 'version', label: mt('currentVersion'), children: control?.current_version ?? mt('versionUnconfirmed') },
        { key: 'authorization', label: mt('authorization'), children: noLease ? mt('communityLicense') : control ? reasonText(control.authorization.reason) : mt('statusUnavailable') },
        { key: 'runtime', label: mt('status'), children: control ? reasonText(control.runtime.reason) : mt('statusUnavailable') },
        { key: 'source', label: mt('sourceCommit'), children: <code>{control?.build?.source_commit ?? mt('buildFactUnavailable')}</code> },
        { key: 'tree', label: mt('sourceTree'), children: <code>{control?.build?.source_tree ?? mt('buildFactUnavailable')}</code> },
        { key: 'built', label: mt('builtAt'), children: control?.build?.built_at ? formatDateTime(control.build.built_at, i18n.resolvedLanguage) : mt('buildFactUnavailable') },
        { key: 'binary', label: mt('binarySHA256'), children: <code>{control?.build?.binary_sha256 ?? mt('buildFactUnavailable')}</code> },
      ]} />
      {control?.configured_version_matches === false ? <Alert type="warning" showIcon message={mt('configuredVersionMismatch')} /> : null}
      {nodeDownloads?.state === 'failed' ? <Alert type="warning" showIcon message={mt('nodeDownloadsFailed')}
        description={`${nodeDownloads.reason ?? ''}${nodeDownloads.checked_at ? ` · ${nodeDownloads.checked_at}` : ''}`} /> : null}
      {nodeDownloads?.state === 'waiting_for_control_upgrade' ? <Alert type="info" showIcon
        message={`${mt('nodeDownloadsWaiting')}${nodeDownloads.source_version ? ` (${nodeDownloads.source_version})` : ''}`} /> : null}
    </Drawer>
  </section>
}

export default function ControlUpgradesPage() {
  const { t } = useTranslation('controlUpgrades')
  const accessToken = useSessionStore((state) => state.accessToken)
  const principal = useSessionStore((state) => state.principal)
  const ownerKey = useSessionStore(sessionOwner)
  const canRead = principal?.scope_kind === 'platform' && principal.tenant_id === null && accessToken &&
    (principal.permissions.includes('control.upgrades.read') || principal.permissions.includes('platform.admin'))
  const canManage = principal?.scope_kind === 'platform' &&
    (principal.permissions.includes('control.upgrades.manage') || principal.permissions.includes('platform.admin'))
  const canNodeRead = principal?.scope_kind === 'platform' &&
    (principal.permissions.includes('nodes.read') || principal.permissions.includes('platform.admin'))
  const canNodeManage = principal?.scope_kind === 'platform' &&
    (principal.permissions.includes('nodes.manage') || principal.permissions.includes('platform.admin'))

  if (!canRead) {
    return <Result className="identity-page identity-forbidden" status="403"
      title={t('errors.forbiddenTitle')} subTitle={t('errors.permissionDenied')} />
  }

  return <section className="identity-page maintenance-page" aria-labelledby="control-upgrades-title">
    <h1 id="control-upgrades-title">{t('title')}</h1>
    <MaintenanceOverview
      key={ownerKey}
      accessToken={accessToken}
      ownerKey={ownerKey}
      canNodeRead={Boolean(canNodeRead)}
      canNodeManage={Boolean(canNodeManage)}
      canManage={Boolean(canManage)}
    />
  </section>
}
