// 添加证书弹窗校验错误间距的布局回归 fixture（PR #26）。
//
// 只复现弹窗里与间距有关的一段真实结构：DNS 服务商（必填，校验错误挂在这里）
// 紧跟「自动续期」，类名与 CertificateListPage 的添加证书弹窗一致
// （identity-modal + certificate-add-modal、Form layout="vertical"）。
// 两个入口共用它，避免 DOM 结构漂移：
// - src/tests/CertificateFormErrorSpacing.test.tsx（jsdom：触发/清除校验、
//   计算样式的层叠结果；jsdom 没有布局，量不到几何位置）
// - scripts/certificate-form-error-spacing-layout.mjs（真实 Chrome 渲染后
//   用 measureCertificateFormLayout 量矩形位置，窄屏长错误 / 桌面短错误对照）
/* eslint-disable react-refresh/only-export-components -- 布局回归 fixture，不是应用代码 */
import { Form, Modal, Select, Switch, type FormInstance } from 'antd'

// 与 resources.zhCN 的 validation.dnsProviderRequired 一致的真实短错误。
export const SHORT_ERROR = 'DNS-01 验证必须选择 DNS 服务商'
// 窄屏下会折成两行的长错误（维护者建议：布局回归可用其他校验错误稳定触发，
// 不必复现截图里那一条；这里仍挂在 DNS 服务商字段上，位置与真实场景相同）。
export const LONG_ERROR = 'DNS-01 验证必须选择 DNS 服务商，请先添加可用的 DNS API 服务商账号后再提交'

export function CertificateAddModalFormFixture({
  form,
  errorMessage,
}: {
  form: FormInstance
  errorMessage: string
}) {
  return (
    <Modal
      className="identity-modal certificate-add-modal"
      width={720}
      title="添加证书"
      open
      footer={null}
      closable={false}
      // 弹窗入场缩放动画只影响测量时机、不影响最终布局，关掉让矩形测量稳定；
      // 校验提示自身的展开动画保留，测量前等它结束。
      transitionName=""
      maskTransitionName=""
    >
      <Form form={form} layout="vertical" requiredMark={false} initialValues={{ auto_renew: true }}>
        <Form.Item
          name="dns_provider_id"
          label="DNS 服务商"
          rules={[{ required: true, message: errorMessage }]}
        >
          <Select
            placeholder="选择已配置的 DNS 服务商"
            options={[{ value: 'provider-1', label: 'Cloudflare primary' }]}
          />
        </Form.Item>
        <Form.Item name="auto_renew" label="自动续期" valuePropName="checked">
          <Switch />
        </Form.Item>
      </Form>
    </Modal>
  )
}

export interface LayoutRect {
  top: number
  bottom: number
  left: number
  right: number
  width: number
  height: number
}

export interface CertificateFormLayout {
  viewportWidth: number
  modalWidth: number
  /** DNS 服务商选择框 */
  select: LayoutRect
  /** 校验错误提示；无错误时为 null */
  explain: (LayoutRect & { text: string; lineHeight: number; lines: number; marginTop: number }) | null
  /** DNS 服务商表单项（含错误提示） */
  dnsItem: LayoutRect & { marginBottom: number; withHelp: boolean }
  /** 「自动续期」表单项 */
  autoRenewItem: LayoutRect & { marginTop: number }
  /** 「自动续期」标签（用户实际看到的文字行） */
  autoRenewLabel: LayoutRect
  /** 选择框底边到错误提示顶边的距离；无错误时为 null */
  gapAboveExplain: number | null
  /** 错误提示底边到「自动续期」顶边的距离；无错误时为 null */
  gapBelowExplain: number | null
  /** 选择框底边到「自动续期」顶边的距离（无错误时即两项间距） */
  gapSelectToAutoRenew: number
  /** 页面是否出现横向溢出 */
  horizontalOverflow: boolean
}

const round = (value: number) => Math.round(value * 100) / 100

function rectOf(element: Element): LayoutRect {
  const rect = element.getBoundingClientRect()
  return {
    top: round(rect.top),
    bottom: round(rect.bottom),
    left: round(rect.left),
    right: round(rect.right),
    width: round(rect.width),
    height: round(rect.height),
  }
}

/** 量当前渲染出的弹窗几何位置（真实浏览器里调用；jsdom 下矩形全为 0）。 */
export function measureCertificateFormLayout(): CertificateFormLayout {
  const modal = document.querySelector('.certificate-add-modal')
  if (!modal) throw new Error('certificate-add-modal not rendered')
  const select = modal.querySelector('.ant-select-selector')
  if (!select) throw new Error('DNS provider select not rendered')
  const dnsItem = select.closest('.ant-form-item')
  if (!dnsItem) throw new Error('DNS provider form item not rendered')
  const autoRenewLabel = [...modal.querySelectorAll('.ant-form-item-label label')].find(
    (label) => label.textContent?.trim() === '自动续期',
  )
  const autoRenewItem = autoRenewLabel?.closest('.ant-form-item')
  if (!autoRenewLabel || !autoRenewItem) throw new Error('auto-renew form item not rendered')
  const explainElement = modal.querySelector('.ant-form-item-explain')

  const selectRect = rectOf(select)
  const autoRenewRect = rectOf(autoRenewItem)
  const explain = explainElement
    ? {
        ...rectOf(explainElement),
        text: explainElement.textContent?.trim() ?? '',
        lineHeight: round(Number.parseFloat(getComputedStyle(explainElement).lineHeight)),
        lines: 0,
        marginTop: round(Number.parseFloat(getComputedStyle(explainElement).marginTop)),
      }
    : null
  if (explain && explain.lineHeight > 0) {
    explain.lines = round(explain.height / explain.lineHeight)
  }

  return {
    viewportWidth: window.innerWidth,
    modalWidth: rectOf(modal).width,
    select: selectRect,
    explain,
    dnsItem: {
      ...rectOf(dnsItem),
      marginBottom: round(Number.parseFloat(getComputedStyle(dnsItem).marginBottom)),
      withHelp: dnsItem.classList.contains('ant-form-item-with-help'),
    },
    autoRenewItem: {
      ...autoRenewRect,
      marginTop: round(Number.parseFloat(getComputedStyle(autoRenewItem).marginTop)),
    },
    autoRenewLabel: rectOf(autoRenewLabel),
    gapAboveExplain: explain ? round(explain.top - selectRect.bottom) : null,
    gapBelowExplain: explain ? round(autoRenewRect.top - explain.bottom) : null,
    gapSelectToAutoRenew: round(autoRenewRect.top - selectRect.bottom),
    horizontalOverflow: document.documentElement.scrollWidth > window.innerWidth,
  }
}
