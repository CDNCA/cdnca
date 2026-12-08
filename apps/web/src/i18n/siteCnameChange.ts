import i18n from './index'

const zhCN = {
  title: '更改 CNAME',
  current: '当前 CNAME',
  mode: '更换方式',
  random: '随机更换',
  specified: '指定更换',
  hostname: '主机名',
  hostnamePlaceholder: '例如 shop',
  domain: '域名',
  domainPlaceholder: '请选择域名',
  preview: '新 CNAME',
  randomPreview: '自动生成主机名',
  warning: '旧 CNAME 约 24 小时后失效，请及时把域名解析改为新地址',
  loading: '正在读取可用域名',
  loadFailed: '可用域名读取失败，请重试',
  empty: '暂无可用 CNAME 域名，请联系管理员配置',
  forbidden: '没有更改此网站 CNAME 的权限',
  invalidLabel: '请输入 1 至 63 位小写字母、数字或连字符，首尾不能为连字符',
  invalidDomain: '所选域名已不可用，请重新选择',
  labelReserved: '此主机名为系统保留名称，请使用其他主机名',
  labelTaken: '此主机名已被使用，请使用其他主机名',
  versionConflict: '网站已更新，请刷新页面后重试',
  idempotencyConflict: '此更换请求发生冲突，请刷新页面后重试',
  siteLocked: '网站已锁定，暂时不能更改 CNAME',
  notFound: '网站不存在或已被删除',
  invalidRequest: '更换参数无效，请重新选择域名并检查主机名',
  busy: 'CNAME 生成任务正在处理，请稍后重试',
  retry: '重试',
  unconfirmed: '暂未收到更换结果，可以关闭弹窗后重试',
  close: '关闭',
  closeDialog: '关闭弹窗',
  cancel: '取消',
  confirm: '确认更换',
}

const enUS: typeof zhCN = {
  title: 'Change CNAME',
  current: 'Current CNAME',
  mode: 'Replacement mode',
  random: 'Random hostname',
  specified: 'Specified hostname',
  hostname: 'Hostname',
  hostnamePlaceholder: 'For example shop',
  domain: 'Domain',
  domainPlaceholder: 'Select a domain',
  preview: 'New CNAME',
  randomPreview: 'Generated hostname',
  warning: 'The old CNAME expires in about 24 hours. Point your domain to the new address before then.',
  loading: 'Loading available domains',
  loadFailed: 'Could not load available domains. Try again.',
  empty: 'No CNAME domain is available. Ask your administrator to configure one.',
  forbidden: 'You cannot change this site’s CNAME.',
  invalidLabel: 'Use 1–63 lowercase letters, digits or hyphens. A hostname cannot start or end with a hyphen.',
  invalidDomain: 'This domain is no longer available. Select another domain.',
  labelReserved: 'This hostname is reserved. Use another hostname.',
  labelTaken: 'This hostname is already in use. Use another hostname.',
  versionConflict: 'The site has changed. Refresh the page and try again.',
  idempotencyConflict: 'This replacement request conflicts. Refresh the page and try again.',
  siteLocked: 'The site is locked. Its CNAME cannot be changed right now.',
  notFound: 'The site does not exist or has been deleted.',
  invalidRequest: 'The replacement is invalid. Select a domain and check the hostname.',
  busy: 'A CNAME generation task is in progress. Try again shortly.',
  retry: 'Retry',
  unconfirmed: 'The replacement result has not arrived. You can close this dialog and retry later.',
  close: 'Close',
  closeDialog: 'Close dialog',
  cancel: 'Cancel',
  confirm: 'Change CNAME',
}

const pseudo = Object.fromEntries(Object.entries(zhCN).map(([key, value]) => [key, `［${value.replace(/[A-Za-z\u4e00-\u9fff]/g, '$&$&')}］`])) as typeof zhCN

export const siteCnameChangeMessages = { 'zh-CN': zhCN, 'en-US': enUS, 'qps-ploc': pseudo, 'qps-Ploc': pseudo }

for (const [locale, messages] of Object.entries(siteCnameChangeMessages)) {
  i18n.addResourceBundle(locale, 'siteCnameChange', messages, true, true)
}
