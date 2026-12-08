import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { spawnSync } from './helpers/large-bash-script.mjs'
import test from 'node:test'

const source = readFileSync(new URL('../scripts/install-node.sh', import.meta.url), 'utf8')
const main = source.slice(source.indexOf('\nmain() {'))
const stage = main.slice(main.indexOf('  require_commands ||'), main.indexOf('  load_console_defaults'))

function run(container, skew = 0, nativeFailure = false) {
  const result = spawnSync('bash', ['-c', `${source.replace(/^main "\$@"\s*$/m, '')}
require_commands() { return 0; }
systemd-detect-virt() { return ${container ? 0 : 1}; }
cdnca_prepare_time_sync() { printf 'NATIVE_PREPARE\\n'; return ${nativeFailure ? 1 : 0}; }
curl() { printf 'HTTP/1.1 200 OK\\r\\nDate: Tue, 08 Dec 2026 19:00:00 GMT\\r\\n\\r\\n'; }
date() { if [ "$2" = +%s ]; then printf '1796756400\\n'; else printf '${1796756400 - skew}\\n'; fi; }
CONTROL_PLANE=https://control.example
${stage}
printf 'CLOCK_CHECK_PASSED\\n'
`], { encoding: 'utf8', env: { ...process.env, INSTALL_LANG: 'en' } })
  return { ...result, output: result.stdout + result.stderr }
}

test('first install in a container inherits host time and still checks the control clock', () => {
  const result = run(true)
  assert.equal(result.status, 0, result.output)
  assert.doesNotMatch(result.output, /NATIVE_PREPARE/)
  assert.match(result.output, /CLOCK_CHECK_PASSED/)
  assert.match(result.output, /0 s/)
})

test('a container with excessive clock skew is refused before enrollment', () => {
  const result = run(true, 900)
  assert.notEqual(result.status, 0)
  assert.match(result.output, /900 s|900 seconds/)
  assert.match(result.output, /CLOCK_SYNC_CONTROL_CHECK_FAILED/)
  assert.doesNotMatch(result.output, /NATIVE_PREPARE|CLOCK_CHECK_PASSED/)
})

test('native first install still configures the host daemon before checking time', () => {
  const result = run(false)
  assert.equal(result.status, 0, result.output)
  assert.match(result.output, /NATIVE_PREPARE/)
  assert.ok(result.output.indexOf('NATIVE_PREPARE') < result.output.indexOf('CLOCK_CHECK_PASSED'))
  const failure = run(false, 0, true)
  assert.notEqual(failure.status, 0)
  assert.match(failure.output, /CLOCK_SYNC_SETUP_FAILED/)
  assert.doesNotMatch(failure.output, /CLOCK_CHECK_PASSED/)
})
