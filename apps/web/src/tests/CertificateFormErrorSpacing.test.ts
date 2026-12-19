// 添加证书弹窗校验错误红字曾紧贴上方选择框、与下一项（自动续期）间距不足（2026-12-19 实机截图）。
const css = Object.values(
  import.meta.glob('../pages/CertificateListPage.css', { eager: true, import: 'default', query: '?raw' }),
)[0] as string

it('gives certificate form validation errors breathing room', () => {
  const explain = css.match(/\.certificate-add-modal \.ant-form-item-explain \{([^}]*)\}/)
  expect(explain?.[1]).toMatch(/margin-top:\s*6px/)
  const withHelp = css.match(/\.certificate-add-modal \.ant-form-item-with-help \{([^}]*)\}/)
  expect(withHelp?.[1]).toMatch(/margin-bottom:\s*20px/)
})
