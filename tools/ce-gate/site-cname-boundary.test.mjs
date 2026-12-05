import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

const source = (path) => readFileSync(new URL(`../../${path}`, import.meta.url), 'utf8')

test('site CNAME service stays inside the community site and DNS scope', () => {
  const service = source('services/control-api/internal/site/cname_change.go')
  assert.doesNotMatch(service, /internal\/package|package_subscription|package_products|sold_package|current_product_snapshot/)
  assert.doesNotMatch(service, /FollowsPackage\s*[:=]\s*true/)
})

test('site CNAME web contract excludes shared allocation workflows', () => {
  const dialog = source('apps/web/src/pages/site-edit/SiteCnameChangeModal.tsx')
  const messages = source('apps/web/src/i18n/siteCnameChange.ts')
  assert.doesNotMatch(dialog + messages, /\/package\/sold|followsPackage|共用套餐|已售套餐/)
  assert.match(source('apps/web/src/api/siteCname.ts'), /follows_package: false/)
  assert.match(source('api/openapi/v1/sites.yaml'), /follows_package: \{type: boolean, const: false\}/)
})
