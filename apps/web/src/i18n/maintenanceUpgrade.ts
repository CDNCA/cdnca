import i18n from './index'

const messages = {
  'zh-CN': {
    versionDetails: '版本详情', nodeVersionSummary: '节点版本摘要', requiredVersionMixed: '按节点查看', nodeCountUnavailable: '未读取', installNewNode: '安装新节点',
    nativeUpload: '上传已签名升级计划', nativeUploadHint: '请选择授权端签发的 JSON 文件（不超过 256 KiB）。浏览器不会重新签名或改写上传内容；服务端验签与预检通过后才执行。',
    nativeUnverified: '待服务器验签', nativePublish: '确认发布升级计划', nativeRefresh: '刷新主控发布状态', nativeClose: '关闭升级确认',
    nativeMaintenanceConfirm: '我已确认备份与回滚方案，同意本次升级短时暂停管理写入并重启主控服务；现有边缘流量不依赖主控在线。',
    nativeInvalidFile: '文件格式、大小或数字范围无效，请使用授权端签发的完整升级计划。',
    nativePermissionDenied: '当前账号无权管理主控升级', nativeSessionExpired: '登录状态已失效，请重新登录后确认升级状态。',
    nativeStatusFailed: '主控发布状态读取失败，执行状态未知；请刷新。', nativeStatusStale: '主控发布状态已过期，请刷新。',
    nativePublished: '计划已发布；这不代表升级执行成功。', nativeOutcomeUnknown: '发布结果未知。请使用同一请求重试，勿重复创建计划。',
    nativeRetry: '重试同一发布请求', nativeRevisionConflict: '发布内容已被其他人修改，请刷新状态并重新上传、确认计划。',
    nativePlanRejected: '签名计划未通过服务器校验，请重新取得有效计划。', nativePublishFailed: '升级计划发布失败，请刷新状态后重试。',
    nativePublication: '主控升级发布记录', nativePublicationReceipt: '发布回执', nativeRevision: '发布版本', nativePlanID: '计划编号',
    nativeInstallationID: '主控编号', nativeVersionChange: '版本变更', nativeRollbackVersion: '回滚版本', nativeBundleDigest: '签名计划 SHA-256',
    nativeArtifactDigest: '目标制品 SHA-256（Base64URL）', nativeRequestID: '请求编号', nativeSequence: '发布序列', nativeChannelRevision: '渠道版本', nativeProtocol: '协议版本',
    nativeExecution: '执行状态', nativePhase: '执行阶段', nativeExecutionReceipt: '执行回执', nativeCompletedAt: '执行完成时间', nativeFailure: '失败说明',
    nativeApplied: '升级已完成', nativeRolledBack: '升级失败，已回滚', nativeFailed: '升级执行失败', nativeRunning: '升级执行中', nativeNotStarted: '尚未开始执行', nativeExecutionUnknown: '执行状态未知',
    nativeHealthFailed: '升级后健康检查未通过', nativeExecutionFailed: '执行器报告异常，请核对服务端审计与运维日志。',
    nativeAutoUpgradeHint: '升级过程会重启管理端服务，如升级失败将自动回滚。', nativeConfirmVersion: '目标版本', nativeFallbackUpload: '授权端未返回签名计划，请手工上传。',
    nativeVersionPick: '升级到版本', nativeVersionLatest: '渠道最新版', nativeVersionLocked: '由服务商锁定',
    nativeVersionNotes: '版本说明', nativeVersionNoNotes: '无版本说明', nativeVersionSchema: '数据库结构版本', nativePublishedAt: '发布时间',
    nativeVersionListFailed: '可选版本读取失败，请刷新后重试。',
    nativeVersionDowngradeNote: '在线升级只能向前；降级需按备份还原，旧版本仅列出不可选的原因。',
    nativeVersionDowngradeTag: '降级', nativeVersionCurrentTag: '当前版本', nativeVersionTargetTag: '渠道目标',
    nativeVersionBlocked: '授权端拒绝签发该版本',
    nativeIssueRefusedTitle: '授权端拒绝签发升级计划',
    issueRefused_same_version: '目标版本与当前版本相同，无法在线升级；请发布更高版本号。',
    nodeDownloadsFailed: '节点安装包自动更新失败，主控继续提供原来的节点包；新装或重装节点可能装到旧版本。请检查主控到发布服务器的网络与签名信任，下次检查会自动重试。',
    nodeDownloadsWaiting: '发布服务器上的最新节点包是其他版本，升级主控到该版本后会自动更新节点安装包',
    issueRefused_downgrade_not_supported: '目标版本低于当前版本，在线升级只能向前；降级需按备份还原。',
    issueRefused_upgrade_plan_artifact_bundle_unavailable: '授权端暂不签发升级计划包（授权、发布渠道或制品不可用），请检查授权状态后重试。',
    issueRefused_installation_banned: '本安装已被授权端停用，无法在线升级。',
    issueRefusedUnknown: '授权端拒绝了本次升级，请刷新状态后重试。',
    targetReason_schema_downgrade: '数据库结构比当前旧，且不在本版本声明的可回退范围内',
    targetReason_schema_unknown: '缺少数据库结构信息，视为不可回退',
    targetReason_current_version_unregistered: '当前版本未在发布清单登记，无法判断能否回退',
    targetReason_downgrade_not_supported: '降级不能在线执行，需按备份还原',
    targetReason_same_version: '已是当前版本', targetReason_target_locked: '服务商已锁定其他版本',
    targetReason_above_channel_target: '高于渠道当前推荐版本', targetReason_version_not_allowed: '不在授权的版本范围内',
    targetReason_protocol_incompatible: '与当前主控协议不兼容', targetReason_artifact_unverified: '发布包校验未完成',
    targetReason_artifact_unavailable: '版本已撤回或不可用', targetReason_target_not_allowed: '不在授权渠道内',
    targetReasonUnknown: '暂不可选',
    targetReason_current_schema_unconfirmed: '无法确认当前数据库结构版本，视为不可回退',
    nativeVersionSchemaUnconfirmed: '未确认（{{reason}}）',
    currentSchemaReason_current_artifact_unverified: '主控未核验到本机安装包',
    currentSchemaReason_current_artifact_unregistered: '授权端未登记本机安装包',
    currentSchemaReason_current_artifact_schema_unknown: '本机安装包未记录数据库结构版本',
    currentSchemaReasonUnknown: '原因未知',
    nativePhaseVerified: '签名已验证', nativePhaseExpanded: '兼容迁移已完成', nativePhasePreflighted: '预检已完成', nativePhaseDrained: '管理写入已暂停',
    nativePhaseControlStopped: '管理 API 已停止', nativePhaseDatabaseBackedUp: '数据库已备份', nativePhaseDatabaseMigrated: '数据库迁移已完成',
    nativeDatabaseRestored: '数据库已从备份还原', nativeBackupDetail: '备份', nativeMigrationDetail: '执行迁移',
    nativePhaseActivated: '新版本已激活', nativePhaseHealthy: '健康检查已通过', nativePhaseContracted: '收尾迁移已完成', nativePhaseCompleted: '执行已完成',
    nativePhaseRollingBack: '正在回滚', nativePhaseRolledBack: '回滚已完成', nativePhaseFailed: '执行失败',
    sourceCommit: '来源提交', sourceTree: '源码树', builtAt: '构建时间', binarySHA256: '运行程序 SHA-256', buildFactUnavailable: '未记录',
    versionUnconfirmed: '版本未确认',
    communityLicense: '社区版免激活', communityReleases: '查看社区版发布页', manualUpgrade: '手动升级',
    manualUpgradeHint: '请先备份，再在主控上使用社区版签名整包升级。', upgradeGuide: '升级指南',
    noOnlineUpgrade: '不支持在线升级', noTargetVersion: '不适用',
    rollbackRequired: '目标版本较低，需回滚流程',
    upgradeControl: '升级主控',
    controlLogsUnavailable: '尚无可读取的主控升级日志',
    masterLogTitle: '主控升级日志', nodeLogTitle: '节点升级日志', logContent: '日志内容', logRefresh: '刷新',
    logEmpty: '暂无升级日志', logLoadFailed: '升级日志读取失败，请刷新重试。', logPermissionDenied: '当前账号无权读取主控升级日志',
    logUpgradeStarted: '开始升级', logPlanCreated: '创建升级任务', planRereleaseVersion: '{version}（序号 {from}→{to}）',
    logEventStart: '开始执行升级任务', logEventPause: '升级任务已暂停', logEventResume: '升级任务已恢复', logEventRollback: '开始回滚', logEventCancel: '升级计划已取消',
    logEventHealthFailed: '健康检查失败', logEventHealthSucceeded: '健康检查通过', logEventOutcomeUncertain: '升级结果未确认',
    logNodeAccepted: '节点已接收升级指令', logNodeClaimed: '节点已领取升级任务', logNodeInstalling: '节点正在安装新版本',
    logNodeHealthy: '节点升级完成，运行正常', logNodeFailed: '节点升级失败', logNodeRollingBack: '节点正在回滚',
    logNodeRolledBack: '节点已回滚', logNodeUncertain: '节点升级结果未确认',
    statusUnavailable: '升级状态未确认',
    statusPermissionDenied: '无权读取维护升级状态',
    statusLoadFailed: '升级状态读取失败，请刷新重试。',
    upgradeRestarting: '升级中，服务重启中',
    authorization: '授权状态',
    configuredVersionMismatch: '配置版本与运行版本不一致',
    loadedNodes: '已加载节点',
    nodeUpgradeWaiting: '等待升级', nodeUpgrading: '升级中', nodeUpgradePaused: '升级已暂停', nodeUpgradeRollingBack: '回滚中',
    nodeUpgradeFailed: '升级失败', nodeUpgradeRolledBack: '升级失败，已回滚',
    nodeRolloutLoadFailed: '节点升级任务读取失败，升级已暂时禁用；请刷新重试。',
    upgradeConfirmTitle: '升级节点', upgradeConfirmMessage: '确定要升级选中的节点吗？', upgradeConfirmNodes: '节点',
    upgradeConfirmNote: '节点逐台升级，健康检查失败会自动回滚到原版本。', upgradeConfirm: '确定', upgradeCancel: '取消',
    upgradeStarted: '已开始升级节点', upgradeOutcomeUnknown: '升级请求结果待确认，请使用同一请求重试，不会重复创建升级任务。',
    nodeStatusUnavailable: '节点升级状态未确认',
    nodeStatusLoadFailed: '部分节点升级状态读取失败，相关升级已禁用。',
    nodeCursorRepeated: '节点分页游标重复，已停止加载；请刷新重试。',
    reasonUnknown: '状态未确认，暂不可升级',
    reason_eligible: '满足升级资格',
    reason_ready: '运行条件已就绪',
    reason_version_unavailable: '运行版本尚未确认',
    reason_protocol_unavailable: '升级协议版本尚未确认',
    reason_candidate_service_unconfigured: '尚未配置发布候选服务',
    reason_candidate_service_unavailable: '发布候选服务暂不可用',
    reason_candidate_expired: '发布候选已过期，请刷新',
    reason_candidate_not_authorized: '发布候选授权未通过',
    reason_entitlement_unavailable: '暂未取得有效授权',
    reason_entitlement_invalid: '授权验签未通过',
    reason_entitlement_state_denied: '当前授权状态不允许升级',
    reason_entitlement_channel_mismatch: '授权与发布渠道不匹配',
    reason_entitlement_version_denied: '目标版本超出授权范围',
    reason_platform_policy_stale: '平台策略已过期',
    reason_release_channel_denied: '发布渠道不允许升级',
    reason_control_upgrade_execution_unavailable: '主控升级执行器未就绪',
    reason_control_upgrade_plan_writer_unconfigured: '尚未启用签名升级计划发布服务',
    reason_control_upgrade_state_unavailable: '升级状态仓库暂不可用',
    reason_control_upgrade_ha_unavailable: '高可用升级所需健康副本数不足',
    reason_control_upgrade_runner_unconfirmed: '签名计划服务已接入，独立升级执行器状态待确认',
    reason_control_upgrade_draining: '主控正在升级维护，暂不接受新的升级',
    reason_control_upgrade_current_release_unverified: '当前版本文件与签名清单不一致，升级执行器已暂停执行升级',
    runtimeHint_control_upgrade_current_release_unverified: '请在主控服务器执行 journalctl -u cdnca-native-control-upgrade-runner，在「refusing plans」一行找到不一致的文件，用当前版本的正式发布包恢复该文件或重新安装当前版本。文件恢复一致后执行器会自动转为就绪。',
    reason_node_upgrade_runtime_unavailable: '节点升级执行器未就绪',
    reason_node_disabled: '节点未启用',
    reason_node_offline: '节点不在线',
    reason_node_capability_unavailable: '节点能力尚未确认',
    reason_upgrade_available: '有可用升级',
    reason_rerelease_available: '有同版本新构建',
    reason_same_version: '当前已经是最新版本',
    reason_target_is_older: '目标版本较低，需回滚流程',
    reason_target_unset: '尚无发布候选',
    reason_license_inactive: '许可证未生效',
    reason_customer_inactive: '客户状态不允许升级',
    reason_channel_inactive: '发布渠道未启用',
    reason_target_not_allowed: '当前安装不允许此目标版本',
    reason_artifact_unavailable: '发布制品不可用',
    reason_artifact_unverified: '发布制品尚未验证',
    reason_protocol_incompatible: '升级协议不兼容',
    reason_version_not_allowed: '目标版本不在允许范围',
    reason_signing_key_unavailable: '发布签名密钥不可用',
    hint_version_unavailable: '运行中的主控程序没有嵌入正式版本号（开发构建）。请用正式发布包安装或升级主控。',
    hint_protocol_unavailable: '主控升级执行器未启用（未设置 CONTROL_UPGRADE_PROTOCOL_VERSION），无法向授权端查询升级候选。请按「原生主控升级运行时」手册启用后重启主控。',
    hint_candidate_service_unconfigured: '主控未配置授权服务地址（LICENSE_SERVICE_URL），无法查询最新版本。请在主控配置中填写后重启主控。',
    hint_candidate_service_unavailable: '主控连接授权端查询升级候选失败，或返回内容验签未通过。请检查主控到授权端的连接与证书，稍后刷新；仍失败请查看主控日志中的 upgrade candidate 记录。',
    hint_candidate_expired: '升级候选已过期，请刷新页面重新获取。',
    hint_candidate_not_authorized: '授权端返回的版本不在本主控授权范围内。请在授权端核对许可证的发布渠道与版本范围。',
    hint_target_unset: '授权端尚未给本主控所在的发布渠道设置主控目标版本。请在授权端「发布渠道」中发布目标版本后刷新。',
    hint_entitlement: '请在主控日志中核对升级受阻的原因。',
    hint_default: '刷新后仍无法确认时，请查看主控日志中的 upgrade candidate 记录，或在授权端核对本主控的发布渠道与许可证。',
    system: '系统升级', maintenance: '维护操作', typeLabel: '维护升级类型', controlTitle: '主控升级', viewLogs: '查看日志', currentVersion: '当前版本', latestVersion: '最新版本', versionUpgrade: '版本升级', latest: '当前已经是最新版本', available: '有可用升级', unknown: '授权状态未知',
    nodeTitle: '节点升级', upgradeNodes: '升级节点', refresh: '刷新', requiredVersion: '要求版本', nodeCount: '节点数',
    nodeID: '节点ID', nodeName: '节点名称', nodeSelectionScope: '节点', status: '状态', action: '操作', noUpgrade: '不需要升级', canUpgrade: '可升级', canRerelease: '可升级（同版本重出 {from}→{to}）',
    rereleaseManualOnce: '该节点手工升级到最新构建一次后，即可在这里更新同版本的新构建。', versionMissing: '未上报版本', pendingCheck: '待检查', upgrade: '升级', startQueued: '开始升级', startQueuedHint: '升级计划已创建但尚未开始，点「开始升级」继续。', cancelQueued: '取消', cancelQueuedHint: '取消这个尚未开始的升级计划，节点可以重新升级。', cancelQueuedTitle: '取消升级计划', cancelQueuedMessage: '取消后该计划不会再下发任何升级命令，已取消的计划无法恢复。', cancelQueuedConfirm: '取消计划', cancelQueuedKeep: '保留', cancelQueuedDone: '升级计划已取消', cancelPausedHint: '取消这个已暂停的升级计划，节点可以重新升级。', cancelPausedMessage: '取消后该计划不再下发升级命令，已取消的计划无法恢复。已有节点开始安装时无法取消。', logs: '日志', noNodes: '暂无节点', noFilteredNodes: '没有匹配的节点', nodeIP: '节点 IP', nodeFilterLabel: '按节点名称或 IP 筛选', nodeFilterPlaceholder: '节点名称或 IP', nodeTotal: '共 {{count}} 个节点', logPrepareSubmitted: '已提交升级，开始准备升级包', noNodePermission: '当前账号没有节点清单权限，仍可通过发布计划管理升级。', nodeLoadFailed: '节点版本读取失败，请稍后重试。',
    installTitle: '节点安装命令', installDescription: '复制后在节点服务器执行', installCommandPending: '命令模板已显示；生成令牌并完成 CA 校验后会自动替换为可执行命令', installTokenPermissionDenied: '当前账号没有查看节点注册凭据的权限', installTokenError: '节点注册凭据获取失败，请刷新后重试', copy: '复制', copied: '已复制',
    maintenanceDescription: '进入维护设置后可配置维护状态、提示文案和节点自动升级策略。', openConfig: '打开系统配置',
    maintenanceOperationTitle: '节点设置',
    migrationNoticeTitle: '迁移前检查', riskWarning: '风险提示', migrationNoticeNoSearchData: '迁移任务只处理主控和节点配置，不迁移 Elasticsearch 历史数据。', migrationNoticeMaintenanceMode: '开始前请先确认维护模式和备份策略，迁移过程中暂停高风险管理操作。', migrationNoticeSignedTask: '任务由受控服务生成、审批并审计，不会在浏览器中直接连接节点或执行命令。',
    nodeSettingsTitle: '节点设置', nodeSettingsDescription: '批量更换节点连接主控的地址。', nodeSettingsUnavailableTitle: '其他节点设置：', nodeSettingsGateways: '网关管理', nodeSettingsNodeList: '节点列表',
    gatewayAddressTitle: '更换主控连接地址', gatewayAddressIntro: '节点用新地址做一次 mTLS 握手（校验网关证书与身份），成功才切换；失败的节点保留旧地址，可重试。',
    gatewayAddressKeepOld: '全部节点切换完成前，请保持旧地址可用。', gatewayAddressAllDone: '全部节点已切换到新地址，现在可以停用旧地址。',
    gatewayAddressAddress: '新连接地址', gatewayAddressAddressHelp: '格式 主机:端口，例如 gateway.cdnca.com:443', gatewayAddressAddressInvalid: '请输入 主机:端口，端口 1–65535',
    gatewayAddressPlaceholder: 'gateway.cdnca.com:443', gatewayAddressServerNamePlaceholder: 'gateway.cdnca.com',
    gatewayAddressServerName: 'SNI 名称（可选）', gatewayAddressServerNameHelp: '留空则使用地址中的主机名；网关证书必须包含这个名称', gatewayAddressServerNameInvalid: 'SNI 名称格式不正确',
    gatewayAddressTarget: '范围', gatewayAddressTargetAll: '全部节点', gatewayAddressTargetRegion: '按区域', gatewayAddressTargetNodes: '选定节点',
    gatewayAddressRegion: '区域', gatewayAddressRegionRequired: '请选择区域', gatewayAddressNodes: '节点', gatewayAddressNodesRequired: '请至少选择一个节点',
    gatewayAddressCode: '两步验证码', gatewayAddressCodeHelp: '这是高风险操作，需要输入身份验证器中的 6 位验证码', gatewayAddressCodeInvalid: '请输入 6 位数字验证码',
    gatewayAddressSubmit: '下发新地址', gatewayAddressSubmitted: '已创建，正在下发到 {{count}} 个节点', gatewayAddressRetry: '重试失败节点', gatewayAddressRetried: '已重新下发到 {{count}} 个节点',
    gatewayAddressRetryCode: '输入验证码后重试', gatewayAddressHistory: '最近的更换记录', gatewayAddressEmpty: '还没有更换过主控连接地址。',
    gatewayAddressSummary: '{{switched}}/{{total}} 已切换', gatewayAddressColumnNode: '节点', gatewayAddressColumnRegion: '区域', gatewayAddressColumnState: '状态', gatewayAddressColumnActive: '当前连接地址', gatewayAddressColumnUpdated: '更新时间',
    gatewayAddressState_pending: '待下发', gatewayAddressState_delivered: '待下发', gatewayAddressState_probing: '探测中', gatewayAddressState_switched: '已切换', gatewayAddressState_failed: '失败', gatewayAddressState_superseded: '已被新的更换取代',
    gatewayAddressError_dial_failed: '连不上新地址，或证书/SNI 校验未通过', gatewayAddressError_handshake_failed: '新地址的网关拒绝了该节点', gatewayAddressError_persist_failed: '节点写入新地址失败',
    gatewayAddressError_port_transition_in_progress: '节点正在进行端口迁移，请稍后重试', gatewayAddressError_not_supported: '节点版本过旧，不支持更换地址，请先升级节点', gatewayAddressError_undelivered: '节点一直离线，24 小时内没有收到',
    gatewayAddressError_untrusted_signature: '节点不信任主控签名', gatewayAddressError_stale_revision: '节点已处理过更新的更换', gatewayAddressError_expired: '指令已过期', gatewayAddressError_invalid_document: '指令格式无效', gatewayAddressError_wrong_node: '指令发给了别的节点', gatewayAddressErrorUnknown: '失败（{{code}}）',
    gatewayAddressRequest_mfa_step_up_required: '验证码无效或已使用，请重新输入', gatewayAddressRequest_gateway_address_no_nodes: '所选范围内没有可用节点', gatewayAddressRequest_gateway_address_too_many_nodes: '一次最多 10000 个节点',
    gatewayAddressRequest_gateway_address_unavailable: '主控未配置边缘发布签名或节点消息通道，暂不能下发', gatewayAddressRequest_gateway_address_nothing_to_retry: '没有可重试的失败节点', gatewayAddressRequest_permission_denied: '当前账号没有管理节点的权限', gatewayAddressRequestFailed: '请求失败，请稍后重试',
    gatewayAddressReadOnly: '当前账号只能查看，不能下发新地址。',
    enabled: '已启用', disabled: '未启用',
    nodeUpgradePreparing_queued: '准备中：等待处理', nodeUpgradePreparing_issuing: '准备中：签发升级授权',
    nodeUpgradePreparing_downloading: '准备中：下载并校验升级包', nodeUpgradePreparing_finalizing: '准备中：生成升级计划', nodeUpgradePreparing_starting: '准备就绪，正在开始升级',
    nodeUpgradePrepareFailed: '准备失败', upgradePreparing: '已提交升级，正在准备升级包，就绪后自动开始。',
    upgradePreparingConflict: '升级包仍在准备中，就绪后才能开始升级。', retryPrepare: '重试', retryPrepareHint: '用这批节点重新准备升级。',
    prepareFailure_license_unavailable: '授权端暂时不可用', prepareFailure_license_outcome_unknown: '授权端响应结果未知',
    prepareFailure_license_rejected: '授权端拒绝签发', prepareFailure_grant_invalid: '升级授权校验失败',
    prepareFailure_artifact_download_failed: '升级包下载失败', prepareFailure_artifact_invalid: '升级包校验失败',
    prepareFailure_cohort_incompatible: '节点已离线或版本已变化', prepareFailure_permission_denied: '当前账号没有升级权限',
    prepareFailure_resource_unavailable: '节点身份正在变更，多次重试仍未完成', prepareFailure_internal_error: '主控内部错误',
    prepareRefusedHttp_400: '授权端认为请求无效（HTTP 400）', prepareRefusedHttp_401: '授权端认证失败（HTTP 401）',
    prepareRefusedHttp_403: '授权端拒绝签发（HTTP 403）', prepareRefusedHttp_422: '授权端无法处理该请求（HTTP 422）',
    autoStartFailed: '未能自动开始：{{reason}}。可点「开始升级」重试。', autoStartApprovalRequired: '开始升级需要审批，请点「开始升级」提交审批。',
    autoStartRefused: '计划状态已变化，未自动开始。',
  },
  'en-US': {
    versionDetails: 'Version details', nodeVersionSummary: 'Node version summary', requiredVersionMixed: 'See individual nodes', nodeCountUnavailable: 'Not loaded', installNewNode: 'Install a new node',
    nativeUpload: 'Upload a signed upgrade plan', nativeUploadHint: 'Choose the JSON file issued by the authorization service (up to 256 KiB). The browser does not re-sign or rewrite it. Execution requires server-side signature verification and preflight.',
    nativeUnverified: 'Awaiting server signature verification', nativePublish: 'Confirm upgrade plan publication', nativeRefresh: 'Refresh control publication status', nativeClose: 'Close upgrade confirmation',
    nativeMaintenanceConfirm: 'I have confirmed backups and rollback, and authorize a brief pause of administrative writes and a control-service restart. Existing edge traffic does not depend on the control plane being online.',
    nativeInvalidFile: 'The file format, size, or numeric range is invalid. Use the complete upgrade plan issued by the authorization service.',
    nativePermissionDenied: 'This account cannot manage control-plane upgrades', nativeSessionExpired: 'The session expired. Sign in again and verify upgrade status.',
    nativeStatusFailed: 'Could not read control publication status. Execution is unknown; refresh to retry.', nativeStatusStale: 'Control publication status is stale. Refresh to continue.',
    nativePublished: 'The plan was published. This does not mean the upgrade completed successfully.', nativeOutcomeUnknown: 'Publication outcome is unknown. Retry the same request; do not create another plan.',
    nativeAutoUpgradeHint: 'The upgrade restarts the management services and rolls back automatically if it fails.', nativeConfirmVersion: 'Target version', nativeFallbackUpload: 'The license service returned no signed plan. Upload it manually.',
    nativeVersionPick: 'Upgrade to version', nativeVersionLatest: 'Channel latest', nativeVersionLocked: 'Locked by the provider',
    nativeVersionNotes: 'Release notes', nativeVersionNoNotes: 'No release notes', nativeVersionSchema: 'Database schema', nativePublishedAt: 'Published at',
    nativeVersionListFailed: 'Could not load the selectable versions. Refresh and try again.',
    nativeVersionDowngradeNote: 'Online upgrades only move forward. Downgrading means restoring a backup; older versions show why they cannot be chosen.',
    nativeVersionDowngradeTag: 'Downgrade', nativeVersionCurrentTag: 'Current', nativeVersionTargetTag: 'Channel target',
    nativeVersionBlocked: 'The license service refused this version',
    nativeIssueRefusedTitle: 'The license service refused to issue the upgrade plan',
    issueRefused_same_version: 'The target version equals the current version, so it cannot be upgraded online. Publish a higher version number.',
    nodeDownloadsFailed: 'The automatic node package update failed; the console keeps serving its current node package, so new or reinstalled nodes may get an older version. Check the console network to the release server and the signing trust; the next check retries automatically.',
    nodeDownloadsWaiting: 'The release server latest node package is another version; the node package updates automatically after the console is upgraded to it',
    issueRefused_downgrade_not_supported: 'The target version is older than the current one. Online upgrades only move forward; restore from a backup to downgrade.',
    issueRefused_upgrade_plan_artifact_bundle_unavailable: 'The license service will not issue the plan bundle now (license, channel or artifact unavailable). Check the license status and retry.',
    issueRefused_installation_banned: 'This installation was disabled by the license service and cannot be upgraded online.',
    issueRefusedUnknown: 'The license service refused this upgrade. Refresh status before retrying.',
    targetReason_schema_downgrade: 'Its database schema is older than the current one and outside this release\'s rollback range',
    targetReason_schema_unknown: 'No database schema facts are recorded, so it is treated as not reversible',
    targetReason_current_version_unregistered: 'The current version is not in the release registry, so reversibility is unknown',
    targetReason_downgrade_not_supported: 'Downgrades cannot run online; restore a backup instead',
    targetReason_same_version: 'Already the current version', targetReason_target_locked: 'The provider locked another version',
    targetReason_above_channel_target: 'Newer than the channel\'s current target', targetReason_version_not_allowed: 'Outside the licensed version range',
    targetReason_protocol_incompatible: 'Incompatible with the current control protocol', targetReason_artifact_unverified: 'Package verification is incomplete',
    targetReason_artifact_unavailable: 'Withdrawn or unavailable', targetReason_target_not_allowed: 'Not in the licensed channel',
    targetReasonUnknown: 'Not selectable right now',
    targetReason_current_schema_unconfirmed: 'The current database schema cannot be confirmed, so it is treated as not reversible',
    nativeVersionSchemaUnconfirmed: 'Unconfirmed ({{reason}})',
    currentSchemaReason_current_artifact_unverified: 'the console could not verify its installed package',
    currentSchemaReason_current_artifact_unregistered: 'the license service has no record of the installed package',
    currentSchemaReason_current_artifact_schema_unknown: 'the installed package records no database schema',
    currentSchemaReasonUnknown: 'reason unknown',
    nativeRetry: 'Retry the same publication request', nativeRevisionConflict: 'The release was changed by someone else. Refresh, upload the plan again, and confirm.',
    nativePlanRejected: 'The server rejected the signed plan. Obtain a valid plan again.', nativePublishFailed: 'Could not publish the upgrade plan. Refresh status before retrying.',
    nativePublication: 'Control upgrade publication', nativePublicationReceipt: 'Publication receipt', nativeRevision: 'Publication version', nativePlanID: 'Plan ID',
    nativeInstallationID: 'Control installation ID', nativeVersionChange: 'Version change', nativeRollbackVersion: 'Rollback version', nativeBundleDigest: 'Signed plan SHA-256',
    nativeArtifactDigest: 'Target artifact SHA-256 (Base64URL)', nativeRequestID: 'Request ID', nativeSequence: 'Release sequence', nativeChannelRevision: 'Channel version', nativeProtocol: 'Protocol version',
    nativeExecution: 'Execution status', nativePhase: 'Execution phase', nativeExecutionReceipt: 'Execution receipt', nativeCompletedAt: 'Execution completed at', nativeFailure: 'Failure details',
    nativeApplied: 'Upgrade completed', nativeRolledBack: 'Upgrade failed and rolled back', nativeFailed: 'Upgrade execution failed', nativeRunning: 'Upgrade running', nativeNotStarted: 'Execution has not started', nativeExecutionUnknown: 'Execution status unknown',
    nativeHealthFailed: 'Post-upgrade health checks failed', nativeExecutionFailed: 'The executor reported a failure. Check server-side audit and operational logs.',
    nativePhaseVerified: 'Signature verified', nativePhaseExpanded: 'Compatible migrations completed', nativePhasePreflighted: 'Preflight completed', nativePhaseDrained: 'Administrative writes paused',
    nativePhaseControlStopped: 'Control API stopped', nativePhaseDatabaseBackedUp: 'Database backed up', nativePhaseDatabaseMigrated: 'Database migrations applied',
    nativeDatabaseRestored: 'Database restored from backup', nativeBackupDetail: 'Backup', nativeMigrationDetail: 'Migrations',
    nativePhaseActivated: 'New version activated', nativePhaseHealthy: 'Health checks passed', nativePhaseContracted: 'Final migrations completed', nativePhaseCompleted: 'Execution completed',
    nativePhaseRollingBack: 'Rolling back', nativePhaseRolledBack: 'Rollback completed', nativePhaseFailed: 'Execution failed',
    sourceCommit: 'Source commit', sourceTree: 'Source tree', builtAt: 'Built at', binarySHA256: 'Running binary SHA-256', buildFactUnavailable: 'Not recorded',
    versionUnconfirmed: 'Version unconfirmed',
    communityLicense: 'No activation required for Community Edition', communityReleases: 'View community releases', manualUpgrade: 'Manual upgrade',
    manualUpgradeHint: 'Back up first, then upgrade the controller with the signed full Community Edition package. ', upgradeGuide: 'Upgrade guide',
    noOnlineUpgrade: 'Online upgrades unsupported', noTargetVersion: 'Not applicable',
    rollbackRequired: 'Target is older; rollback required',
    upgradeControl: 'Upgrade control plane',
    controlLogsUnavailable: 'No control-plane upgrade logs are available',
    masterLogTitle: 'Control plane upgrade log', nodeLogTitle: 'Node upgrade log', logContent: 'Log content', logRefresh: 'Refresh',
    logEmpty: 'No upgrade log yet', logLoadFailed: 'Could not read the upgrade log. Refresh to retry.', logPermissionDenied: 'This account cannot read the control plane upgrade log',
    logUpgradeStarted: 'Upgrade started', logPlanCreated: 'Upgrade task created', planRereleaseVersion: '{version} (release sequence {from}→{to})',
    logEventStart: 'Upgrade task started', logEventPause: 'Upgrade task paused', logEventResume: 'Upgrade task resumed', logEventRollback: 'Rollback started', logEventCancel: 'Upgrade plan cancelled',
    logEventHealthFailed: 'Health check failed', logEventHealthSucceeded: 'Health check passed', logEventOutcomeUncertain: 'Upgrade outcome unconfirmed',
    logNodeAccepted: 'Node accepted the upgrade command', logNodeClaimed: 'Node claimed the upgrade task', logNodeInstalling: 'Node is installing the new version',
    logNodeHealthy: 'Node upgraded and healthy', logNodeFailed: 'Node upgrade failed', logNodeRollingBack: 'Node is rolling back',
    logNodeRolledBack: 'Node rolled back', logNodeUncertain: 'Node upgrade outcome unconfirmed',
    statusUnavailable: 'Upgrade status unconfirmed',
    statusPermissionDenied: 'Permission to read maintenance upgrade status denied',
    statusLoadFailed: 'Could not load upgrade status. Refresh to retry.',
    upgradeRestarting: 'Upgrading: services are restarting',
    authorization: 'Authorization',
    configuredVersionMismatch: 'Configured version differs from running version',
    loadedNodes: 'Loaded nodes',
    nodeUpgradeWaiting: 'Waiting to upgrade', nodeUpgrading: 'Upgrading', nodeUpgradePaused: 'Upgrade paused', nodeUpgradeRollingBack: 'Rolling back',
    nodeUpgradeFailed: 'Upgrade failed', nodeUpgradeRolledBack: 'Upgrade failed, rolled back',
    nodeRolloutLoadFailed: 'Could not read node upgrade tasks; upgrades are disabled until a refresh succeeds.',
    upgradeConfirmTitle: 'Upgrade nodes', upgradeConfirmMessage: 'Upgrade the selected nodes?', upgradeConfirmNodes: 'Nodes',
    upgradeConfirmNote: 'Nodes are upgraded one at a time; a failed health check rolls back to the previous version automatically.', upgradeConfirm: 'OK', upgradeCancel: 'Cancel',
    upgradeStarted: 'Node upgrade started', upgradeOutcomeUnknown: 'The upgrade request outcome is unknown. Retry the same request; no duplicate upgrade task is created.',
    nodeStatusUnavailable: 'Node upgrade status unconfirmed',
    nodeStatusLoadFailed: 'Some node upgrade statuses could not be loaded; those upgrades are disabled.',
    nodeCursorRepeated: 'Repeated node cursor; loading stopped. Refresh to retry.',
    reasonUnknown: 'Status unconfirmed; upgrade unavailable',
    reason_eligible: 'Upgrade eligibility confirmed',
    reason_ready: 'Runtime ready',
    reason_version_unavailable: 'Running version unconfirmed',
    reason_protocol_unavailable: 'Upgrade protocol version unconfirmed',
    reason_candidate_service_unconfigured: 'Release candidate service is not configured',
    reason_candidate_service_unavailable: 'Release candidate service unavailable',
    reason_candidate_expired: 'Release candidate expired; refresh required',
    reason_candidate_not_authorized: 'Release candidate authorization failed',
    reason_entitlement_unavailable: 'Valid entitlement unavailable',
    reason_entitlement_invalid: 'Entitlement signature invalid',
    reason_entitlement_state_denied: 'Entitlement state does not permit upgrade',
    reason_entitlement_channel_mismatch: 'Entitlement and release channel differ',
    reason_entitlement_version_denied: 'Target version outside entitlement range',
    reason_platform_policy_stale: 'Platform policy expired',
    reason_release_channel_denied: 'Release channel does not permit upgrade',
    reason_control_upgrade_execution_unavailable: 'Control-plane upgrade executor is not ready',
    reason_control_upgrade_plan_writer_unconfigured: 'Signed upgrade plan publication is not enabled',
    reason_control_upgrade_state_unavailable: 'Upgrade state repository is unavailable',
    reason_control_upgrade_ha_unavailable: 'Not enough healthy replicas for HA upgrade',
    reason_control_upgrade_runner_unconfirmed: 'Signed plan service connected; independent runner unconfirmed',
    reason_control_upgrade_draining: 'Control-plane upgrade maintenance is in progress',
    reason_control_upgrade_current_release_unverified: 'The current release files do not match the signed manifest; the upgrade runner has paused upgrades',
    runtimeHint_control_upgrade_current_release_unverified: 'On the control server, run journalctl -u cdnca-native-control-upgrade-runner and find the mismatched file on the "refusing plans" line. Restore it from the official package of the current version, or reinstall the current version. The runner becomes ready by itself once the files match again.',
    reason_node_upgrade_runtime_unavailable: 'Node upgrade executor is not ready',
    reason_node_disabled: 'Node disabled',
    reason_node_offline: 'Node offline',
    reason_node_capability_unavailable: 'Node capability unconfirmed',
    reason_upgrade_available: 'Upgrade available',
    reason_rerelease_available: 'New build of the same version',
    reason_same_version: 'Already on the latest version',
    reason_target_is_older: 'Target is older; rollback required',
    reason_target_unset: 'No release candidate',
    reason_license_inactive: 'License inactive',
    reason_customer_inactive: 'Customer state does not permit upgrade',
    reason_channel_inactive: 'Release channel inactive',
    reason_target_not_allowed: 'Target version is not allowed for this installation',
    reason_artifact_unavailable: 'Release artifact unavailable',
    reason_artifact_unverified: 'Release artifact not verified',
    reason_protocol_incompatible: 'Upgrade protocol incompatible',
    reason_version_not_allowed: 'Target version outside the allowed range',
    reason_signing_key_unavailable: 'Release signing key unavailable',
    hint_version_unavailable: 'The running controller binary has no release version embedded (development build). Install or upgrade it from an official release package.',
    hint_protocol_unavailable: 'The controller upgrade runtime is not enabled (CONTROL_UPGRADE_PROTOCOL_VERSION is unset), so no upgrade candidate can be requested. Enable it per the native controller upgrade runbook and restart the controller.',
    hint_candidate_service_unconfigured: 'The controller has no license service address (LICENSE_SERVICE_URL), so the latest version cannot be read. Configure it and restart the controller.',
    hint_candidate_service_unavailable: 'The controller could not reach the license service for an upgrade candidate, or the answer failed verification. Check the connection and certificates to the license service and refresh later; if it persists, see the upgrade candidate entries in the controller log.',
    hint_candidate_expired: 'The upgrade candidate expired. Refresh the page to read it again.',
    hint_candidate_not_authorized: 'The version offered by the license service is outside this controller\'s license. Check the license channel and version range on the license service.',
    hint_target_unset: 'The license service has no controller target version for this controller\'s release channel yet. Publish one under release channels on the license service, then refresh.',
    hint_entitlement: 'Check the controller logs for the reason the upgrade was blocked.',
    hint_default: 'If it stays unconfirmed after a refresh, see the upgrade candidate entries in the controller log, or check this controller\'s channel and license on the license service.',
    system: 'System upgrade', maintenance: 'Maintenance actions', typeLabel: 'Maintenance and upgrade type', controlTitle: 'Control plane upgrade', viewLogs: 'View logs', currentVersion: 'Current version', latestVersion: 'Latest version', versionUpgrade: 'Version upgrade', latest: 'Already on the latest version', available: 'Upgrade available', unknown: 'Authorization status unknown',
    nodeTitle: 'Node upgrades', upgradeNodes: 'Upgrade nodes', refresh: 'Refresh', requiredVersion: 'Required version', nodeCount: 'Nodes',
    nodeID: 'Node ID', nodeName: 'Node name', nodeSelectionScope: 'nodes', status: 'Status', action: 'Actions', noUpgrade: 'No upgrade needed', canUpgrade: 'Upgrade available', canRerelease: 'Upgrade available (same-version re-release {from}→{to})',
    rereleaseManualOnce: 'Upgrade this node by hand to the latest build once; new builds of the same version can then be applied here.', versionMissing: 'Version not reported', pendingCheck: 'Pending check', upgrade: 'Upgrade', startQueued: 'Start upgrade', startQueuedHint: 'The upgrade plan was created but has not started. Select Start upgrade to continue.', cancelQueued: 'Cancel', cancelQueuedHint: 'Cancel this upgrade plan before it starts; the node can then be upgraded again.', cancelQueuedTitle: 'Cancel upgrade plan', cancelQueuedMessage: 'After cancelling, this plan sends no upgrade command. A cancelled plan cannot be resumed.', cancelQueuedConfirm: 'Cancel plan', cancelQueuedKeep: 'Keep', cancelQueuedDone: 'Upgrade plan cancelled', cancelPausedHint: 'Cancel this paused upgrade plan so the node can be upgraded again.', cancelPausedMessage: 'The plan sends no more upgrade commands once cancelled, and a cancelled plan cannot be resumed. A plan whose nodes started installing cannot be cancelled.', logs: 'Logs', noNodes: 'No nodes', noFilteredNodes: 'No matching nodes', nodeIP: 'Node IP', nodeFilterLabel: 'Filter by node name or IP', nodeFilterPlaceholder: 'Node name or IP', nodeTotal: '{{count}} nodes in total', logPrepareSubmitted: 'Upgrade submitted; preparing the package', noNodePermission: 'Node list permission is not available; use rollout plans to manage upgrades.', nodeLoadFailed: 'Failed to load node versions. Try again later.',
    installTitle: 'Node install command', installDescription: 'Copy it and run it on the node server', installCommandPending: 'The command template is already shown; it becomes executable after the token and CA checks complete', installTokenPermissionDenied: 'This account cannot view the node registration key', installTokenError: 'Could not load the node registration key. Refresh and retry.', copy: 'Copy', copied: 'Copied',
    maintenanceDescription: 'Configure maintenance mode, its message, and automatic node upgrades from system settings.', openConfig: 'Open system settings',
    maintenanceOperationTitle: 'Node settings',
    migrationNoticeTitle: 'Before migration', riskWarning: 'Risk warning', migrationNoticeNoSearchData: 'The task moves control-plane and node configuration; Elasticsearch history is not migrated.', migrationNoticeMaintenanceMode: 'Confirm maintenance mode and backups first, then pause high-risk administrative actions while the task runs.', migrationNoticeSignedTask: 'The controlled service creates, approves, and audits the task. The browser never connects to nodes or executes commands directly.',
    nodeSettingsTitle: 'Node settings', nodeSettingsDescription: 'Change the address nodes use to reach the control plane, in bulk.', nodeSettingsUnavailableTitle: 'Other node settings:', nodeSettingsGateways: 'Gateway management', nodeSettingsNodeList: 'Node list',
    gatewayAddressTitle: 'Change the control-plane connection address', gatewayAddressIntro: 'Each node first completes an mTLS handshake with the new address (Gateway certificate and identity checked) and only switches when it succeeds. Nodes that fail keep the old address and can be retried.',
    gatewayAddressKeepOld: 'Keep the old address reachable until every node has switched.', gatewayAddressAllDone: 'Every node has switched to the new address. You can retire the old one now.',
    gatewayAddressAddress: 'New connection address', gatewayAddressAddressHelp: 'host:port, for example gateway.cdnca.com:443', gatewayAddressAddressInvalid: 'Enter host:port with a port from 1 to 65535',
    gatewayAddressPlaceholder: 'gateway.cdnca.com:443', gatewayAddressServerNamePlaceholder: 'gateway.cdnca.com',
    gatewayAddressServerName: 'SNI name (optional)', gatewayAddressServerNameHelp: 'Empty uses the host of the address; the Gateway certificate must include this name', gatewayAddressServerNameInvalid: 'The SNI name is not valid',
    gatewayAddressTarget: 'Scope', gatewayAddressTargetAll: 'All nodes', gatewayAddressTargetRegion: 'By region', gatewayAddressTargetNodes: 'Selected nodes',
    gatewayAddressRegion: 'Region', gatewayAddressRegionRequired: 'Choose a region', gatewayAddressNodes: 'Nodes', gatewayAddressNodesRequired: 'Choose at least one node',
    gatewayAddressCode: 'Two-step verification code', gatewayAddressCodeHelp: 'This is a high-risk action. Enter the 6-digit code from your authenticator.', gatewayAddressCodeInvalid: 'Enter the 6-digit code',
    gatewayAddressSubmit: 'Send new address', gatewayAddressSubmitted: 'Created. Sending to {{count}} nodes.', gatewayAddressRetry: 'Retry failed nodes', gatewayAddressRetried: 'Sent again to {{count}} nodes',
    gatewayAddressRetryCode: 'Enter the code to retry', gatewayAddressHistory: 'Recent changes', gatewayAddressEmpty: 'The connection address has not been changed yet.',
    gatewayAddressSummary: '{{switched}}/{{total}} switched', gatewayAddressColumnNode: 'Node', gatewayAddressColumnRegion: 'Region', gatewayAddressColumnState: 'Status', gatewayAddressColumnActive: 'Current address', gatewayAddressColumnUpdated: 'Updated',
    gatewayAddressState_pending: 'Waiting to send', gatewayAddressState_delivered: 'Waiting to send', gatewayAddressState_probing: 'Probing', gatewayAddressState_switched: 'Switched', gatewayAddressState_failed: 'Failed', gatewayAddressState_superseded: 'Replaced by a newer change',
    gatewayAddressError_dial_failed: 'Could not reach the new address, or the certificate/SNI check failed', gatewayAddressError_handshake_failed: 'The Gateway at the new address refused this node', gatewayAddressError_persist_failed: 'The node could not save the new address',
    gatewayAddressError_port_transition_in_progress: 'A port migration is running on the node; retry later', gatewayAddressError_not_supported: 'The node is too old to change its address; upgrade it first', gatewayAddressError_undelivered: 'The node stayed offline and did not receive it within 24 hours',
    gatewayAddressError_untrusted_signature: 'The node does not trust the control-plane signature', gatewayAddressError_stale_revision: 'The node already handled a newer change', gatewayAddressError_expired: 'The instruction expired', gatewayAddressError_invalid_document: 'The instruction is not valid', gatewayAddressError_wrong_node: 'The instruction was for another node', gatewayAddressErrorUnknown: 'Failed ({{code}})',
    gatewayAddressRequest_mfa_step_up_required: 'The code is wrong or already used; enter it again', gatewayAddressRequest_gateway_address_no_nodes: 'No usable node in the chosen scope', gatewayAddressRequest_gateway_address_too_many_nodes: 'At most 10000 nodes per change',
    gatewayAddressRequest_gateway_address_unavailable: 'The control plane has no edge publication signer or node messaging configured; this cannot be sent yet', gatewayAddressRequest_gateway_address_nothing_to_retry: 'No failed node to retry', gatewayAddressRequest_permission_denied: 'This account cannot manage nodes', gatewayAddressRequestFailed: 'Request failed; try again later',
    gatewayAddressReadOnly: 'This account can view changes but cannot send a new address.',
    enabled: 'Enabled', disabled: 'Disabled',
    nodeUpgradePreparing_queued: 'Preparing: waiting', nodeUpgradePreparing_issuing: 'Preparing: issuing the upgrade grant',
    nodeUpgradePreparing_downloading: 'Preparing: downloading and verifying the package', nodeUpgradePreparing_finalizing: 'Preparing: creating the upgrade plan', nodeUpgradePreparing_starting: 'Ready, starting the upgrade',
    nodeUpgradePrepareFailed: 'Preparation failed', upgradePreparing: 'Upgrade submitted. The package is being prepared and the upgrade starts once it is ready.',
    upgradePreparingConflict: 'The upgrade package is still being prepared. Start the upgrade once it is ready.', retryPrepare: 'Retry', retryPrepareHint: 'Prepare the upgrade of these nodes again.',
    prepareFailure_license_unavailable: 'The license service is unavailable', prepareFailure_license_outcome_unknown: 'The license service outcome is unknown',
    prepareFailure_license_rejected: 'The license service refused to issue', prepareFailure_grant_invalid: 'The upgrade grant failed verification',
    prepareFailure_artifact_download_failed: 'The upgrade package download failed', prepareFailure_artifact_invalid: 'The upgrade package failed verification',
    prepareFailure_cohort_incompatible: 'A node went offline or its version changed', prepareFailure_permission_denied: 'This account has no upgrade permission',
    prepareFailure_resource_unavailable: 'A node identity change did not settle after several attempts', prepareFailure_internal_error: 'Internal control plane error',
    prepareRefusedHttp_400: 'The license service rejected the request as invalid (HTTP 400)', prepareRefusedHttp_401: 'The license service did not accept the credentials (HTTP 401)',
    prepareRefusedHttp_403: 'The license service refused to issue (HTTP 403)', prepareRefusedHttp_422: 'The license service could not process the request (HTTP 422)',
    autoStartFailed: 'The upgrade did not start automatically: {{reason}}. Select Start upgrade to retry.', autoStartApprovalRequired: 'Starting the upgrade needs an approval. Select Start upgrade to submit it.',
    autoStartRefused: 'The plan changed, so the upgrade did not start automatically.',
  },
} as const

type Key = keyof typeof messages['zh-CN']

for (const [locale, resources] of Object.entries(messages)) {
  i18n.addResourceBundle(locale, 'maintenanceUpgrade', resources, true, true)
}

if (import.meta.env.MODE === 'test') {
  const pseudo = Object.fromEntries(Object.entries(messages['zh-CN']).map(([key, value]) => [
    key,
    `［${[...value].map((character) => /\s|\d/.test(character) ? character : `${character}~`).join('')}］`,
  ])) as Record<Key, string>
  for (const locale of ['qps-ploc', 'qps-Ploc']) i18n.addResourceBundle(locale, 'maintenanceUpgrade', pseudo, true, true)
}

export function maintenanceUpgradeMessage(language: string, key: Key): string {
  return i18n.getFixedT(language, 'maintenanceUpgrade')(key)
}

export function upgradeTargetReasonMessage(language: string, reason: string): string {
  const key = `targetReason_${reason}`
  return maintenanceUpgradeMessage(language, Object.hasOwn(messages['zh-CN'], key) ? key as Key : 'targetReasonUnknown')
}

// Why a node upgrade preparation failed; a License refusal names License's reason when known,
// or the HTTP status of a refusal without one (http_<status>).
export function preparationFailureMessage(language: string, code: string, reason?: string): string {
  const key = `prepareFailure_${code}`
  const text = maintenanceUpgradeMessage(language, Object.hasOwn(messages['zh-CN'], key) ? key as Key : 'prepareFailure_internal_error')
  if (code !== 'license_rejected' || !reason) return text
  const httpKey = `prepareRefusedHttp_${reason.replace(/^http_/, '')}`
  if (reason.startsWith('http_')) return Object.hasOwn(messages['zh-CN'], httpKey) ? maintenanceUpgradeMessage(language, httpKey as Key) : text
  return `${text}${language.startsWith('zh') ? '：' : ': '}${issueRefusalMessage(language, 'upgrade_target_blocked', reason)}`
}

// Why a ready plan was not started automatically after its preparation.
export function autoStartFailureMessage(language: string, code: string, reason?: string): string {
  if (code === 'approval_required') return maintenanceUpgradeMessage(language, 'autoStartApprovalRequired')
  if (code === 'start_refused') return maintenanceUpgradeMessage(language, 'autoStartRefused')
  return maintenanceUpgradeFormat(language, 'autoStartFailed', { reason: preparationFailureMessage(language, code, reason) })
}

/** The current database schema head on the version picker. Null is unconfirmed, shown with its reason. */
export function currentSchemaHeadMessage(language: string, head: number | null, reason?: string): string {
  if (head !== null) return String(head)
  const key = `currentSchemaReason_${reason ?? ''}`
  return maintenanceUpgradeFormat(language, 'nativeVersionSchemaUnconfirmed', {
    reason: maintenanceUpgradeMessage(language, Object.hasOwn(messages['zh-CN'], key) ? key as Key : 'currentSchemaReasonUnknown') })
}

// Why the license service refused POST /issue: reason_code of upgrade_target_blocked,
// else the passed-through License code; unknown ones fall back to the target reason text.
export function issueRefusalMessage(language: string, code: string, reason?: string): string {
  const value = code === 'upgrade_target_blocked' && reason ? reason : code
  const key = `issueRefused_${value}`
  if (Object.hasOwn(messages['zh-CN'], key)) return maintenanceUpgradeMessage(language, key as Key)
  if (code === 'upgrade_target_blocked' && reason) return upgradeTargetReasonMessage(language, reason)
  return maintenanceUpgradeMessage(language, 'issueRefusedUnknown')
}

// The next step for a controller candidate that cannot be confirmed.
export function maintenanceUpgradeCandidateHint(language: string, reason: string): string {
  const key = reason.startsWith('entitlement_') ? 'hint_entitlement' : `hint_${reason}`
  return maintenanceUpgradeMessage(language, Object.hasOwn(messages['zh-CN'], key) ? key as Key : 'hint_default')
}

export function maintenanceUpgradeReasonMessage(language: string, reason: string): string {
  const key = `reason_${reason}`
  return maintenanceUpgradeMessage(language, Object.hasOwn(messages['zh-CN'], key) ? key as Key : 'reasonUnknown')
}

// The operator's next step for a control upgrade runner that is not ready, if any.
export function maintenanceUpgradeRuntimeHint(language: string, reason: string): string | undefined {
  const key = `runtimeHint_${reason}`
  return Object.hasOwn(messages['zh-CN'], key) ? maintenanceUpgradeMessage(language, key as Key) : undefined
}

/** maintenanceUpgradeMessage with interpolation values. */
export function maintenanceUpgradeFormat(language: string, key: Key, values: Record<string, string | number>): string {
  return i18n.getFixedT(language, 'maintenanceUpgrade')(key, values)
}

/** Node state of a gateway address change. */
export function gatewayAddressStateMessage(language: string, state: string): string {
  const key = `gatewayAddressState_${state}`
  return Object.hasOwn(messages['zh-CN'], key) ? maintenanceUpgradeMessage(language, key as Key) : state
}

/** Node failure reason (gatewayaddr.Error*) of a gateway address change. */
export function gatewayAddressErrorMessage(language: string, code: string): string {
  const key = `gatewayAddressError_${code}`
  return Object.hasOwn(messages['zh-CN'], key)
    ? maintenanceUpgradeMessage(language, key as Key)
    : maintenanceUpgradeFormat(language, 'gatewayAddressErrorUnknown', { code })
}

/** API error code of a gateway address request. */
export function gatewayAddressRequestMessage(language: string, code: string): string {
  const key = `gatewayAddressRequest_${code}`
  return maintenanceUpgradeMessage(language, Object.hasOwn(messages['zh-CN'], key) ? key as Key : 'gatewayAddressRequestFailed')
}
