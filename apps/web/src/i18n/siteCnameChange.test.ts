import { describe, expect, it } from 'vitest'
import i18n from './index'
import { siteCnameChangeMessages } from './siteCnameChange'

describe('site CNAME change messages', () => {
  it('registers matching complete locale keys and an expanded pseudo locale', () => {
    const keys = Object.keys(siteCnameChangeMessages['zh-CN']).sort()
    for (const [locale, messages] of Object.entries(siteCnameChangeMessages)) {
      expect(Object.keys(messages).sort()).toEqual(keys)
      expect(i18n.hasResourceBundle(locale, 'siteCnameChange')).toBe(true)
      expect(Object.values(messages).every(Boolean)).toBe(true)
    }
    expect(siteCnameChangeMessages['qps-ploc'].confirm.length).toBeGreaterThan(siteCnameChangeMessages['zh-CN'].confirm.length)
  })
})
