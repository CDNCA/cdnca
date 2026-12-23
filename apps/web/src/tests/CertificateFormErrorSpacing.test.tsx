import { act, screen, waitFor, within } from '@testing-library/react'
import { Form, type FormInstance } from 'antd'

import {
  CertificateAddModalFormFixture,
  LONG_ERROR,
  SHORT_ERROR,
} from '../../scripts/certificate-form-error-spacing-fixture'
import certificateStyles from '../pages/CertificateListPage.css?raw'
import baseStyles from '../styles.css?raw'
import { renderWithProviders } from '../test/render'

// 添加证书弹窗校验错误红字曾紧贴上方选择框、与下一项（自动续期）间距不足
// （2026-12-19 实机截图）。jsdom 没有布局引擎，量不到实际像素间距；这里用
// 真实 antd Form 触发/清除校验，断言 DOM 顺序与计算样式的层叠结果
// （全局 styles.css 先、懒加载的 CertificateListPage.css 后，与真实应用一致）。
// 实际几何位置（桌面短错误一行 / 窄屏长错误两行、互不遮挡、错误消失后
// 间距恢复）由 scripts/certificate-form-error-spacing-layout.mjs 在真实
// Chrome 里量：修复前上 2px / 下 4px，修复后上 6px / 下 12px。
describe('certificate add modal form error spacing', () => {
  let style: HTMLStyleElement
  let form: FormInstance

  beforeEach(() => {
    style = document.createElement('style')
    style.textContent = `${baseStyles}\n${certificateStyles}`
  })

  afterEach(() => {
    style.remove()
  })

  function renderFixture(errorMessage: string) {
    function Harness() {
      const [instance] = Form.useForm()
      form = instance
      return <CertificateAddModalFormFixture form={instance} errorMessage={errorMessage} />
    }
    renderWithProviders(<Harness />)
    // jsdom 不实现 :where() 的低优先级：antd 用 :where(.css-…) 包裹的
    // margin-bottom 在真实 Chrome 里输给 .identity-modal 的 16px（布局脚本
    // 实测），在 jsdom 里却按普通类选择器算。把样式表放到 antd 注入的样式
    // 之后，得到与 Chrome 相同的层叠结果。
    document.head.append(style)
    const dialog = screen.getByRole('dialog')
    const dnsItem = within(dialog).getByLabelText('DNS 服务商').closest('.ant-form-item')!
    const autoRenewItem = within(dialog).getByRole('switch', { name: '自动续期' }).closest('.ant-form-item')!
    return { dialog, dnsItem, autoRenewItem }
  }

  it.each([
    ['short', SHORT_ERROR],
    ['long', LONG_ERROR],
  ])('spaces the %s validation error between the DNS provider select and auto-renew, then restores', async (_name, errorMessage) => {
    const { dialog, dnsItem, autoRenewItem } = renderFixture(errorMessage)

    // 无错误：没有提示，项间距是 identity-modal 的 16px，自动续期在 DNS 项之后。
    expect(within(dialog).queryByText(errorMessage)).not.toBeInTheDocument()
    expect(dnsItem).not.toHaveClass('ant-form-item-with-help')
    expect(getComputedStyle(dnsItem).marginBottom).toBe('16px')
    expect(dnsItem.compareDocumentPosition(autoRenewItem) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()

    // 稳定触发校验错误：DNS 服务商必填未选（与真实提交同一条规则）。
    await act(async () => {
      await form.validateFields().catch(() => undefined)
    })
    const explain = (await within(dialog).findByText(errorMessage)).closest('.ant-form-item-explain')!
    expect(dnsItem).toHaveClass('ant-form-item-with-help')
    // 提示在选择框与「自动续期」之间。
    expect(dnsItem.contains(explain)).toBe(true)
    expect(explain.compareDocumentPosition(autoRenewItem) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    // 层叠结果：上方 margin 吃掉选择框溢出的 4px 后实际 6px，
    // 下方 margin 12px 即实际 12px（antd margin-offset 抵消项 margin-bottom，
    // 所以间距加在提示自身而不是 .ant-form-item-with-help 上）。
    expect(getComputedStyle(explain).marginTop).toBe('10px')
    expect(getComputedStyle(explain).marginBottom).toBe('12px')
    expect(getComputedStyle(explain).lineHeight).toBe('1.5')

    // 选好服务商后错误消失，间距恢复到无错误时。
    await act(async () => {
      form.setFieldsValue({ dns_provider_id: 'provider-1' })
      await form.validateFields()
    })
    await waitFor(() => expect(within(dialog).queryByText(errorMessage)).not.toBeInTheDocument())
    expect(dnsItem).not.toHaveClass('ant-form-item-with-help')
    expect(getComputedStyle(dnsItem).marginBottom).toBe('16px')
  })
})
