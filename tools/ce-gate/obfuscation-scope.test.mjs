import assert from 'node:assert/strict'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { execFileSync, spawnSync } from 'node:child_process'
import test from 'node:test'

for (const [name, file, content, passes, message] of [
  ['allows the generic tool in its exact build file', 'scripts/ce-release/obfuscation.mjs', 'garble\n', true, 'PASS'],
  ['rejects the tool outside build files', 'services/tool.go', 'garble\n', false, '构建范围外'],
  ['allows the exact existing DNS corruption comment', 'services/control-api/internal/dnsproviderremote/namecheap.go', '// Writing the set back would drop or garble this record.\n', true, 'PASS'],
  ['still rejects tool code in that DNS file', 'services/control-api/internal/dnsproviderremote/namecheap.go', '// use garble build\n', false, '构建范围外'],
  ['keeps trust checks inside allowed build files', 'scripts/ce-release/obfuscation.mjs', 'anchorEntitlementTrust\n', false, 'STRICT'],
  ['keeps private domains blocked inside allowed build files', 'scripts/ce-release/obfuscation.mjs', 'private-fixture.invalid\n', false, '真实客户域名'],
  ['keeps the old commercial switch blocked', 'scripts/ce-release/build.sh', 'CDNCA_GARBLE\n', false, 'STRICT'],
]) test(name, (t) => {
  const root = mkdtempSync(join(tmpdir(), 'ce-gate-scope-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const git = (args) => execFileSync('git', args, { cwd: root, encoding: 'utf8', stdio: 'pipe' }).trim()
  git(['init', '--quiet', '--initial-branch=main'])
  mkdirSync(join(root, 'tools/ce-gate'), { recursive: true })
  copyFileSync(new URL('./commercial-leak-check.sh', import.meta.url), join(root, 'tools/ce-gate/commercial-leak-check.sh'))
  writeFileSync(join(root, 'tools/ce-gate/baseline-hits.txt'), '')
  writeFileSync(join(root, 'tools/ce-gate/baseline-migration-comment-hits.txt'), '')
  mkdirSync(join(root, file, '..'), { recursive: true }); writeFileSync(join(root, file), content)
  git(['add', '--', 'tools/ce-gate/commercial-leak-check.sh', 'tools/ce-gate/baseline-hits.txt', 'tools/ce-gate/baseline-migration-comment-hits.txt', file])
  git(['-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '--quiet', '-m', 'gate fixture'])
  const patterns = join(root, 'private-patterns'); writeFileSync(patterns, 'private-fixture\\.invalid\n')
  const result = spawnSync('bash', ['tools/ce-gate/commercial-leak-check.sh'], { cwd: root, encoding: 'utf8',
    env: { ...process.env, CE_GATE_BASE: git(['rev-parse', 'HEAD']), CE_GATE_PRIVATE_PATTERNS: patterns } })
  assert.equal(result.status === 0, passes, result.stdout + result.stderr)
  assert.ok((result.stdout + result.stderr).includes(message))
})
