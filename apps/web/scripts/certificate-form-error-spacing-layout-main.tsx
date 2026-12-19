// 真实浏览器布局测量的入口：渲染 fixture，依次量「无错误 → 校验错误 →
// 选好服务商后错误消失」三个状态，把结果写进 #layout-result 供
// certificate-form-error-spacing-layout.mjs 用 CDP 从 Chrome 读取。
// CSS 导入顺序与真实应用一致：main.tsx 先 @cdnca/ui 与全局样式，
// CertificateListPage.css 是懒加载页样式、后到。
import '@ant-design/v5-patch-for-react-19'
import '@cdnca/ui/styles.css'
import '../src/styles.css'
import '../src/styles/compact-toolbar.css'
import '../src/styles/tech-look.css'
import '../src/pages/CertificateListPage.css'

import { CdncaProvider } from '@cdnca/ui'
import { Form } from 'antd'
import { createRoot } from 'react-dom/client'

import {
  CertificateAddModalFormFixture,
  LONG_ERROR,
  SHORT_ERROR,
  measureCertificateFormLayout,
} from './certificate-form-error-spacing-fixture'

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))
// antd 校验提示展开/收起动画（motionDurationFast）结束后再量，避免量到中间高度。
// 不用 requestAnimationFrame：无头 Chrome 下它可能一直不触发；
// 量矩形时浏览器会强制同步布局，不需要等帧。
const settle = () => sleep(600)

async function main() {
  const progress = (step: string) => {
    document.getElementById('layout-result')!.textContent = JSON.stringify({ step })
  }
  const errorMessage = new URLSearchParams(window.location.search).get('error') === 'long' ? LONG_ERROR : SHORT_ERROR
  let form: ReturnType<typeof Form.useForm>[0] | undefined
  function Harness() {
    const [instance] = Form.useForm()
    form = instance
    return (
      <CdncaProvider>
        <CertificateAddModalFormFixture form={instance} errorMessage={errorMessage} />
      </CdncaProvider>
    )
  }
  createRoot(document.getElementById('root')!).render(<Harness />)
  progress('mounted')
  await settle()
  if (!form) throw new Error('form not mounted')

  progress('initial')
  const initial = measureCertificateFormLayout()
  // 稳定触发校验错误：DNS 服务商必填未选（与真实提交时同一条规则）。
  await form.validateFields().catch(() => undefined)
  progress('with-error')
  await settle()
  const withError = measureCertificateFormLayout()
  // 选好服务商后重新校验，错误消失，间距应恢复到无错误时。
  form.setFieldsValue({ dns_provider_id: 'provider-1' })
  await form.validateFields()
  progress('cleared')
  await settle()
  const cleared = measureCertificateFormLayout()

  const result = document.getElementById('layout-result')!
  result.textContent = JSON.stringify({ errorMessage, initial, withError, cleared })
  document.title = 'layout-done'
}

main().catch((error: unknown) => {
  const result = document.getElementById('layout-result')
  if (result) result.textContent = JSON.stringify({ error: String(error) })
  document.title = 'layout-error'
})
