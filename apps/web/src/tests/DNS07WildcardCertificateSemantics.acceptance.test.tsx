import { vi } from 'vitest'

import { certificatesApi } from '../api/certificates'
import { canonicalSiteDomain } from '../api/sites'
import { enUS, zhCN } from '../i18n/resources'

describe('DNS-07 wildcard certificate semantics', () => {
  it('explains exact one-label wildcard coverage in Chinese and English', () => {
    const chinese = zhCN.certificates.editor.domainsExtra
    expect(chinese).toContain('仅覆盖一层子域名')
    expect(chinese).toContain('不覆盖 example.com')
    expect(chinese).toContain('a.b.example.com')

    const english = enUS.certificates.editor.domainsExtra
    expect(english).toContain('one subdomain label only')
    expect(english).toContain('does not cover example.com')
    expect(english).toContain('a.b.example.com')
  })

  it('preserves wildcard SANs when an IDN is normalized and sent for DNS-01', async () => {
    const domain = canonicalSiteDomain('*.例子.测试.')
    if (!domain) throw new Error('valid wildcard rejected')
    const post = vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({ id: 'order', status: 'pending' }, { status: 202 }))
    await certificatesApi.create('token', {
      domains: [domain], challenge_type: 'dns-01', dns_provider_id: 'provider', auto_renew: true,
    }, 'wildcard-order')
    expect(JSON.parse(String(post.mock.calls[0][1]?.body)).domains).toEqual(['*.xn--fsqu00a.xn--0zwm56d'])
  })
})
