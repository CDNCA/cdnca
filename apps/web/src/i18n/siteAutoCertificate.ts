import i18n from './index'

const zhCN = {
  enable: '自动申请并绑定证书',
  whenAdded: '新增域名时优先复用有效证书，未覆盖时自动申请并续期',
  requiresHTTPS: '开启 HTTPS 时自动处理证书',
  retry: '重试',
  state: {
    queued: '正在检查证书和验证方式',
    issuing: '正在验证域名并签发证书',
    publishing: '证书已绑定，正在等待节点确认',
    ready: '节点已确认证书',
  },
  failure: {
    dns_required: '请添加并验证覆盖全部域名的 DNS API，通配符必须使用 DNS 验证',
    dns_selection_required: '未找到覆盖全部域名的解析区，请在证书管理中指定 DNS API',
    authorization_expired: '请重新登录并确认网站和证书管理权限',
    site_changed: '网站或证书绑定已变更，请刷新后重试',
    order_in_progress: '已有相同域名的申请，请在证书管理中查看进度，签发后重试绑定',
    http_not_ready: '请检查域名是否已接入可用节点，或配置 DNS API',
    challenge_failed: '验证记录写入或下发失败，请检查 DNS 写入权限和节点状态',
    propagation_failed: '验证记录尚未生效，请检查权威 DNS 解析',
    issuer_unavailable: '签发机构不可用，请检查证书默认设置',
    issuance_failed: '签发失败，请在证书申请记录中核对原因',
    binding_failed: '绑定失败，请检查证书有效期和域名覆盖范围',
    delivery_failed: '节点未全部确认证书，请检查节点连接后重试',
    timeout: '处理超时，请先核对证书申请和节点状态',
    request_failed: '自动申请未完成，请检查证书权限和服务状态后重试',
  },
}

const enUS: typeof zhCN = {
  enable: 'Request and bind certificates automatically',
  whenAdded: 'When adding domains, reuse a valid certificate or request one with automatic renewal.',
  requiresHTTPS: 'Manage certificates automatically when you turn on HTTPS.',
  retry: 'Retry',
  state: {
    queued: 'Checking certificates and validation methods',
    issuing: 'Validating domains and issuing the certificate',
    publishing: 'Certificate bound. Waiting for nodes to confirm.',
    ready: 'Nodes confirmed the certificate.',
  },
  failure: {
    dns_required: 'Verify a DNS account covering every domain. Wildcards require DNS validation.',
    dns_selection_required: 'No matching zone found. Choose a DNS account in Certificates.',
    authorization_expired: 'Sign in again and check site and certificate permissions.',
    site_changed: 'Site or certificate binding changed. Refresh and retry.',
    order_in_progress: 'An order is already in progress. Check Certificates and retry binding after issuance.',
    http_not_ready: 'Connect the domains to available nodes or configure a DNS account.',
    challenge_failed: 'Challenge delivery failed. Check DNS write permissions and node status.',
    propagation_failed: 'Challenge not visible yet. Check authoritative DNS records.',
    issuer_unavailable: 'Issuer unavailable. Check certificate defaults.',
    issuance_failed: 'Issuance failed. Check the certificate order for details.',
    binding_failed: 'Binding failed. Check certificate validity and domain coverage.',
    delivery_failed: 'Some nodes have not confirmed the certificate. Check connectivity and retry.',
    timeout: 'Request timed out. Check orders and node status before retrying.',
    request_failed: 'Request incomplete. Check certificate permissions and service status before retrying.',
  },
}

for (const [locale, messages] of Object.entries({ 'zh-CN': zhCN, 'en-US': enUS, 'qps-ploc': zhCN, 'qps-Ploc': zhCN })) {
  i18n.addResourceBundle(locale, 'siteAutoCertificate', messages, true, true)
}
