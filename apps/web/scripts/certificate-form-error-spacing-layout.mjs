// 添加证书弹窗校验错误间距的真实布局回归（PR #26）。
//
// jsdom 没有布局引擎，量不到矩形位置；这个脚本用 Vite 把 fixture
// （真实 antd Form + 真实全局/页面 CSS，见 *-layout-main.tsx 的导入顺序）
// 打包后，用系统 Chrome 无头渲染两个对照场景并断言几何位置：
//   - 桌面 1280px + 真实短错误「DNS-01 验证必须选择 DNS 服务商」（一行）
//   - 窄屏 390px + 长错误（折成两行）
// 每场景量三态：无错误 → 校验错误出现 → 选好 DNS 服务商后错误消失，
// 确认选择框、校验提示、「自动续期」互不遮挡，且错误消失后间距恢复。
//
// 用法（在 apps/web 下，已 pnpm install）：
//   node scripts/certificate-form-error-spacing-layout.mjs
// Chrome 不在 PATH 时用 CHROME_BIN 指定：
//   CHROME_BIN=/path/to/chrome node scripts/certificate-form-error-spacing-layout.mjs
// 找不到 Chrome 时以退出码 2 明确失败，不静默跳过。
/* global process, console, URL, setTimeout, clearTimeout, WebSocket */
import { execFileSync, spawn } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, extname, join, normalize } from 'node:path'
import { fileURLToPath } from 'node:url'

import react from '@vitejs/plugin-react'
import { build } from 'vite'

const scriptsDir = dirname(fileURLToPath(import.meta.url))

function findChrome() {
  if (process.env.CHROME_BIN) return process.env.CHROME_BIN
  for (const name of ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'chrome']) {
    try {
      return execFileSync('which', [name], { encoding: 'utf8' }).trim()
    } catch {
      // 继续找下一个候选名
    }
  }
  for (const path of [
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
  ]) {
    try {
      execFileSync('test', ['-x', path])
      return path
    } catch {
      // 继续找下一个候选路径
    }
  }
  return null
}

if (typeof WebSocket === 'undefined') {
  console.error('需要 Node 22+（内置 WebSocket 驱动 Chrome CDP），当前 ' + process.version)
  process.exit(2)
}
const chrome = findChrome()
if (!chrome) {
  console.error('未找到 Chrome/Chromium：请安装后重试，或用 CHROME_BIN=/path/to/chrome 指定。')
  process.exit(2)
}

const outDir = mkdtempSync(join(tmpdir(), 'cdnca-cert-spacing-layout-'))
let server
try {
  await build({
    configFile: false,
    root: scriptsDir,
    base: './',
    logLevel: 'error',
    plugins: [react()],
    build: {
      outDir,
      emptyOutDir: true,
      rollupOptions: {
        input: join(scriptsDir, 'certificate-form-error-spacing-layout.html'),
      },
    },
  })

  // module script 在 file:// 下被 CORS 拦，起一个只服务构建产物的本地静态服务。
  const mime = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
    '.woff2': 'font/woff2',
  }
  server = createServer((request, response) => {
    const pathname = decodeURIComponent(new URL(request.url, 'http://127.0.0.1').pathname)
    const file = normalize(join(outDir, pathname))
    if (!file.startsWith(outDir)) {
      response.writeHead(403).end()
      return
    }
    try {
      response.writeHead(200, { 'content-type': mime[extname(file)] ?? 'application/octet-stream' })
      response.end(readFileSync(file))
    } catch {
      response.writeHead(404).end()
    }
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const pageUrl = `http://127.0.0.1:${server.address().port}/certificate-form-error-spacing-layout.html`

  // 用 CDP 驱动 Chrome（Node 内置 WebSocket，无第三方依赖）：真实时间等待
  // fixture 跑完三态。不能用 --dump-dom + 虚拟时间：antd 校验提示的高度
  // 动画在虚拟时间下不推进，量到的提示高度是 0。
  async function runScenario({ name, width, height, error }) {
    const profileDir = mkdtempSync(join(tmpdir(), 'cdnca-cert-spacing-chrome-'))
    const browser = spawn(
      chrome,
      [
        '--headless=new',
        '--disable-gpu',
        '--disable-dev-shm-usage',
        '--no-sandbox',
        '--hide-scrollbars',
        '--remote-debugging-port=0',
        `--user-data-dir=${profileDir}`,
        'about:blank',
      ],
      { stdio: ['ignore', 'ignore', 'pipe'] },
    )
    try {
      const wsUrl = await new Promise((resolve, reject) => {
        let stderr = ''
        const timer = setTimeout(() => reject(new Error(`${name}: Chrome 启动超时：${stderr.slice(-500)}`)), 30_000)
        browser.stderr.on('data', (chunk) => {
          stderr += chunk
          const match = stderr.match(/DevTools listening on (ws:\/\/\S+)/)
          if (match) {
            clearTimeout(timer)
            resolve(match[1])
          }
        })
        browser.once('exit', (code) => {
          clearTimeout(timer)
          reject(new Error(`${name}: Chrome 提前退出（${code}）：${stderr.slice(-500)}`))
        })
      })
      const socket = new WebSocket(wsUrl)
      await new Promise((resolve, reject) => {
        socket.addEventListener('open', resolve, { once: true })
        socket.addEventListener('error', reject, { once: true })
      })
      let nextId = 0
      const pending = new Map()
      socket.addEventListener('message', (event) => {
        const message = JSON.parse(event.data)
        if (message.id && pending.has(message.id)) {
          pending.get(message.id)(message)
          pending.delete(message.id)
        }
      })
      const send = (method, params = {}, sessionId) =>
        new Promise((resolve, reject) => {
          const id = ++nextId
          pending.set(id, (message) =>
            message.error ? reject(new Error(`${method}: ${message.error.message}`)) : resolve(message.result),
          )
          socket.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }))
        })
      try {
        const { targetId } = await send('Target.createTarget', { url: 'about:blank' })
        const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true })
        await send('Page.enable', {}, sessionId)
        await send(
          'Emulation.setDeviceMetricsOverride',
          { width, height, deviceScaleFactor: 1, mobile: width < 600 },
          sessionId,
        )
        await send('Page.navigate', { url: `${pageUrl}?error=${error}` }, sessionId)
        const deadline = Date.now() + 30_000
        for (;;) {
          const { result } = await send(
            'Runtime.evaluate',
            { expression: "document.getElementById('layout-result')?.textContent ?? ''", returnByValue: true },
            sessionId,
          )
          const text = result.value ?? ''
          if (text) {
            const parsed = JSON.parse(text)
            if (parsed.error) throw new Error(`${name}: fixture 运行失败：${parsed.error}`)
            if (parsed.withError) return { name, ...parsed }
            if (Date.now() > deadline) throw new Error(`${name}: fixture 未跑完，停在步骤 ${parsed.step ?? '未知'}`)
          } else if (Date.now() > deadline) {
            throw new Error(`${name}: fixture 未输出布局结果`)
          }
          await new Promise((resolve) => setTimeout(resolve, 200))
        }
      } finally {
        socket.close()
      }
    } finally {
      browser.kill()
      try {
        rmSync(profileDir, { recursive: true, force: true })
      } catch {
        // Chrome 退出前可能还占着 profile 文件，临时目录留给系统清理。
      }
    }
  }

  const scenarios = [
    await runScenario({ name: '桌面短错误', width: 1280, height: 900, error: 'short' }),
    await runScenario({ name: '窄屏长错误', width: 390, height: 844, error: 'long' }),
  ]

  if (process.env.LAYOUT_DEBUG) console.log(JSON.stringify(scenarios, null, 2))

  const failures = []
  const check = (scenario, condition, message) => {
    if (!condition) failures.push(`${scenario.name}: ${message}`)
  }
  // 矩形是否重叠（留 0.5px 容差给亚像素取整）。
  const overlaps = (a, b) =>
    a.left < b.right - 0.5 && b.left < a.right - 0.5 && a.top < b.bottom - 0.5 && b.top < a.bottom - 0.5

  for (const scenario of scenarios) {
    const { initial, withError, cleared } = scenario
    // 无错误：没有提示，选择框与「自动续期」是 identity-modal 的常规项间距。
    check(scenario, initial.explain === null, '无错误时不应有校验提示')
    check(scenario, !initial.dnsItem.withHelp, '无错误时 DNS 项不应带 ant-form-item-with-help')
    check(scenario, !initial.horizontalOverflow, '无错误时出现横向溢出')

    // 有错误：提示在选择框与「自动续期」之间，三者互不遮挡、上下都有间距。
    check(scenario, withError.explain !== null, '校验后应出现错误提示')
    check(scenario, withError.dnsItem.withHelp, '校验后 DNS 项应带 ant-form-item-with-help')
    if (withError.explain) {
      check(
        scenario,
        withError.explain.text === scenario.errorMessage,
        `提示文案应为「${scenario.errorMessage}」，实际「${withError.explain.text}」`,
      )
      check(scenario, !overlaps(withError.select, withError.explain), '选择框与校验提示重叠')
      check(scenario, !overlaps(withError.explain, withError.autoRenewItem), '校验提示与「自动续期」重叠')
      check(scenario, !overlaps(withError.select, withError.autoRenewItem), '选择框与「自动续期」重叠')
      // 目标实际间距：提示上方 6px、下方 12px（容差 1px）。注意这不是
      // CSS 里写的 margin 值：选择框向下溢出控件容器 4px 吃掉上方 margin，
      // antd 的 margin-offset 又抵消表单项 margin-bottom，详见
      // CertificateListPage.css 中 .ant-form-item-explain 规则的注释。
      // 修复前实测上 2px / 下 4px。
      check(
        scenario,
        withError.gapAboveExplain >= 5,
        `提示与上方选择框间距应 ≥5px，实际 ${withError.gapAboveExplain}px`,
      )
      check(
        scenario,
        withError.gapBelowExplain >= 11,
        `提示与下方「自动续期」间距应 ≥11px，实际 ${withError.gapBelowExplain}px`,
      )
      check(
        scenario,
        withError.explain.right <= withError.select.right + 1,
        '校验提示右边缘超出选择框（横向溢出）',
      )
    }
    check(scenario, !withError.horizontalOverflow, '有错误时出现横向溢出')

    // 错误消失：提示移除，间距恢复到无错误时。
    check(scenario, cleared.explain === null, '选好服务商后校验提示应消失')
    check(scenario, !cleared.dnsItem.withHelp, '错误消失后 DNS 项不应带 ant-form-item-with-help')
    check(
      scenario,
      Math.abs(cleared.gapSelectToAutoRenew - initial.gapSelectToAutoRenew) <= 1,
      `错误消失后间距应恢复到 ${initial.gapSelectToAutoRenew}px，实际 ${cleared.gapSelectToAutoRenew}px`,
    )
    check(
      scenario,
      Math.abs(cleared.dnsItem.marginBottom - initial.dnsItem.marginBottom) <= 0.5,
      `错误消失后 margin-bottom 应恢复到 ${initial.dnsItem.marginBottom}px，实际 ${cleared.dnsItem.marginBottom}px`,
    )
  }

  // 对照本身成立：桌面短错误一行、窄屏长错误两行。
  const [desktop, narrow] = scenarios
  check(desktop, desktop.withError.explain?.lines < 1.5, `桌面短错误应为一行，实际 ${desktop.withError.explain?.lines} 行`)
  check(
    narrow,
    narrow.withError.explain?.lines >= 1.5 && narrow.withError.explain?.lines < 2.5,
    `窄屏长错误应为两行，实际 ${narrow.withError.explain?.lines} 行`,
  )
  check(narrow, narrow.withError.modalWidth < desktop.withError.modalWidth, '窄屏弹窗应比桌面窄')

  for (const scenario of scenarios) {
    const { initial, withError, cleared } = scenario
    console.log(
      [
        `${scenario.name}（视口 ${withError.viewportWidth}px，弹窗 ${withError.modalWidth}px）`,
        `提示 ${withError.explain?.height}px / ${withError.explain?.lines} 行`,
        `上间距 ${withError.gapAboveExplain}px`,
        `下间距 ${withError.gapBelowExplain}px`,
        `无错误间距 ${initial.gapSelectToAutoRenew}px`,
        `错误消失后间距 ${cleared.gapSelectToAutoRenew}px`,
      ].join('，'),
    )
  }

  if (failures.length > 0) {
    console.error(`\n布局回归失败（${failures.length} 项）：`)
    for (const failure of failures) console.error(`- ${failure}`)
    process.exit(1)
  }
  console.log('\n布局回归通过：选择框、校验提示、「自动续期」互不遮挡，错误消失后间距恢复。')
} finally {
  server?.close()
  if (process.env.KEEP_LAYOUT_FIXTURE) {
    console.error(`fixture 构建产物保留在 ${outDir}`)
  } else {
    rmSync(outDir, { recursive: true, force: true })
  }
}
