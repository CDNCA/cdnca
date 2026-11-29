import i18n from './index'

// NF34: CC auto-ban history tab of the block log page.
const messages: Record<string, Record<string, unknown>> = {
  'zh-CN': {
    tabs: { ccBans: 'CC 自动封禁' },
    ccBans: {
      rule: 'CC 规则', count: '封禁次数', firstBannedAt: '首次封禁', lastBannedAt: '最近封禁', search: '搜索',
      window: '最近 {{days}} 天', empty: '暂无 CC 自动封禁记录', truncated: '仅显示最近 100 条，请按 IP 缩小范围。',
      tenant: '租户', tenantPlaceholder: '搜索租户主账号', tenantLookupFailed: '租户列表加载失败，请重试。',
      unknownSite: '网站名称不可用', unknownRule: '规则名称不可用', release: '解除封禁', confirmRelease: '确认解除',
      releaseTarget: '{{domain}} · {{ip}}', checking: '正在查询当前封禁状态',
      activeUntil: '{{source}} · 封禁至 {{until}}', notActive: '当前没有该网站对该 IP 的有效封禁，历史记录仍会保留',
      releaseAccepted: '已提交解除封禁，正在下发到节点', releaseUnknown: '操作结果未确认，已重新查询当前封禁状态',
    },
  },
  'en-US': {
    tabs: { ccBans: 'CC auto-bans' },
    ccBans: {
      rule: 'CC rule', count: 'Bans', firstBannedAt: 'First banned', lastBannedAt: 'Last banned', search: 'Search',
      window: 'Last {{days}} days', empty: 'No CC auto-bans', truncated: 'Showing the latest 100; filter by IP to narrow it.',
      tenant: 'Tenant', tenantPlaceholder: 'Search tenant owners', tenantLookupFailed: 'Could not load tenants. Try again.',
      unknownSite: 'Site name unavailable', unknownRule: 'Rule name unavailable', release: 'Release ban', confirmRelease: 'Confirm release',
      releaseTarget: '{{domain}} · {{ip}}', checking: 'Checking the current ban', activeUntil: '{{source}} · Banned until {{until}}',
      notActive: 'No active ban for this site and IP. History is retained.',
      releaseAccepted: 'Release accepted; delivering to nodes', releaseUnknown: 'Outcome unconfirmed; the current ban has been queried again',
    },
  },
  'qps-ploc': {
    tabs: { ccBans: '[!! ÇÇ åüţö-ßåñs !!]' },
    ccBans: {
      rule: '[!! ÇÇ rülê !!]', count: '[!! ßåñs !!]', firstBannedAt: '[!! Fïrsţ ßåññêð !!]', lastBannedAt: '[!! Låsţ ßåññêð !!]',
      search: '[!! Sêårçh !!]', window: '[!! Låsţ {{days}} ðåÿs !!]', empty: '[!! Ñö ÇÇ åüţö-ßåñs !!]',
      truncated: '[!! Shöwïñg ţhê låţêsţ 100 !!]', tenant: '[!! Ţêñåñţ !!]', tenantPlaceholder: '[!! Sêårçh ţêñåñţ öwñêrs !!]',
      tenantLookupFailed: '[!! Çöülð ñöţ löåð ţêñåñţs !!]',
      unknownSite: '[!! Sïţê ñåmê üñåvåïlåßlê !!]', unknownRule: '[!! Rülê ñåmê üñåvåïlåßlê !!]',
      release: '[!! Rêlêåsê ßåñ !!]', confirmRelease: '[!! Çöñfïrm rêlêåsê !!]', releaseTarget: '[!! {{domain}} · {{ip}} !!]',
      checking: '[!! Çhêçkïñg ţhê çürrêñţ ßåñ !!]', activeUntil: '[!! {{source}} · ßåññêð üñţïl {{until}} !!]',
      notActive: '[!! Ñö åçţïvê ßåñ för ţhïs sïţê åñð ÏP Hïsţörÿ ïs rêţåïñêð !!]',
      releaseAccepted: '[!! Rêlêåsê åççêpţêð ðêlïvêrïñg ţö ñöðês !!]', releaseUnknown: '[!! Öüţçömê üñçöñfïrmêð çürrêñţ ßåñ qüêrïêð ågåïñ !!]',
    },
  },
}

for (const [locale, blockState] of Object.entries({ ...messages, 'qps-Ploc': messages['qps-ploc'] })) {
  i18n.addResourceBundle(locale, 'analyticsLogs', { blockState }, true, true)
}
