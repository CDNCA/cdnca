import assert from 'node:assert/strict'
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { spawnSync } from './helpers/large-bash-script.mjs'
import test from 'node:test'

// issue #20: moving a node that already ran the agent to a new control plane
// failed five times because the blank-host gate reported one leftover per
// run. Even with --reinstall the gate must remain read-only.
const source = readFileSync(new URL('../scripts/install-node.sh', import.meta.url), 'utf8')
const script = source.replace(/^main "\$@"\s*$/m, '')

function fixture() {
  const root = mkdtempSync(join(tmpdir(), 'cdnca-node-reinstall-'))
  let isolated = script
  for (const prefix of ['/usr/local', '/etc', '/opt', '/var/lib', '/var/log', '/run', '/usr/sbin/nginx',
    '/usr/share/doc/cdnca-edge-agent', '/usr/lib/sysusers.d', '/usr/lib/tmpfiles.d']) {
    isolated = isolated.replace(new RegExp(`${prefix}(?=/|["'\\s;]|$)`, 'g'), join(root, prefix.slice(1)))
  }
  for (const prefix of ['/usr/lib/cdnca-edge-agent', '/usr/lib/systemd/system', '/usr/libexec/cdnca-edge-agent-helper', '/usr/libexec/cdnca-edge-agent']) {
    isolated = isolated.replaceAll(`"${prefix}`, `"${join(root, prefix.slice(1))}`)
  }
  const file = (path, contents = 'x', mode = 0o600) => {
    const target = join(root, path)
    mkdirSync(dirname(target), { recursive: true })
    writeFileSync(target, contents, { mode })
    return target
  }
  const run = (body, env = {}) => spawnSync('bash', ['-c', `${isolated}\n${body}`, 'fixture', root],
    { encoding: 'utf8', env: { ...process.env, ...env }, timeout: 15000 })
  return { root, file, run }
}

// systemctl stub: a unit is loaded while its file exists under the fixture
// root; every call is logged so mutations can be rejected.
const hostStubs = `
ROOT="$1"
uname() { if [[ "$1" == -s ]]; then printf Linux; else printf x86_64; fi; }
systemctl() {
  printf '%s\\n' "$*" >>"$ROOT/systemctl.log"
  if [[ "$1" == show ]]; then
    if [[ -e "$ROOT/usr/lib/systemd/system/$2" || -e "$ROOT/etc/systemd/system/$2" ]]; then printf 'loaded\\n'; else printf 'not-found\\n'; fi
  fi
  return 0
}
flock() { return 0; }
stat() { printf '0:1:600\\n'; }
preflight_listening_ports() { :; }
`
function hostFixture() {
  const value = fixture()
  value.file('etc/os-release', 'ID=ubuntu\nVERSION_ID="24.04"\n')
  mkdirSync(join(value.root, 'run/systemd/system'), { recursive: true })
  mkdirSync(join(value.root, 'run/lock'), { recursive: true })
  mkdirSync(join(value.root, 'var/lib'), { recursive: true })
  return value
}
// A host that already ran a node under another control plane (issue #20).
function previouslyInstalled(value) {
  for (const dir of ['var/lib/cdnca-node-install', 'opt/cdnca-node/current', 'etc/cdnca-edge-agent/identity',
    'var/lib/cdnca-edge', 'var/lib/cdnca-node-monitoring', 'var/lib/cdnca-edge-agent',
    'var/log/cdnca-edge-agent', 'usr/lib/cdnca-edge-agent/versions/1.0.56',
    'usr/libexec/cdnca-edge-agent', 'var/lib/cdnca-edge-agent-backups',
    'var/lib/cdnca-edge-agent-packaging', 'var/lib/cdnca-edge-agent-helper',
    'usr/share/doc/cdnca-edge-agent', 'var/lib/dynroute']) {
    mkdirSync(join(value.root, dir), { recursive: true })
  }
  value.file('usr/libexec/cdnca-edge-agent-helper')
  value.file('usr/lib/sysusers.d/cdnca-edge-agent.conf')
  value.file('usr/lib/tmpfiles.d/cdnca-edge-agent.conf')
  value.file('etc/logrotate.d/cdnca-edge-agent')
  mkdirSync(join(value.root, 'usr/local/share'), { recursive: true })
  symlinkSync(join(value.root, 'opt/cdnca-node/current/runtime/openresty'), join(value.root, 'usr/local/openresty'))
  symlinkSync(join(value.root, 'opt/cdnca-node/current/lua/share/cdnca'), join(value.root, 'usr/local/share/cdnca'))
  mkdirSync(join(value.root, 'opt/cdnca'), { recursive: true })
  symlinkSync(join(value.root, 'opt/cdnca-node/current/lua/l4geo'), join(value.root, 'opt/cdnca/l4geo'))
  for (const unit of ['cdnca-edge-agent.service', 'cdnca-edge-agent-helper.service', 'cdnca-edge-agent-helper.socket']) {
    value.file(`usr/lib/systemd/system/${unit}`, '[Unit]\n')
  }
  value.file('etc/systemd/system/cdnca-edge-agent.service.d/zz-cdnca-systemd-compat.conf')
  mkdirSync(join(value.root, 'etc/systemd/system/multi-user.target.wants'), { recursive: true })
  symlinkSync(join(value.root, 'usr/lib/systemd/system/cdnca-edge-agent.service'),
    join(value.root, 'etc/systemd/system/multi-user.target.wants/cdnca-edge-agent.service'))
  mkdirSync(join(value.root, 'etc/systemd/system/sockets.target.wants'), { recursive: true })
  symlinkSync(join(value.root, 'usr/lib/systemd/system/cdnca-edge-agent-helper.socket'),
    join(value.root, 'etc/systemd/system/sockets.target.wants/cdnca-edge-agent-helper.socket'))
}

test('issue #20: without --reinstall the gate lists every leftover in one run and refuses', () => {
  const value = hostFixture()
  try {
    previouslyInstalled(value)
    const result = value.run(`${hostStubs}\nassert_blank_host`)
    assert.notEqual(result.status, 0)
    assert.match(result.stderr, /首次安装已停止/)
    for (const leftover of ['cdnca-node-install', 'opt/cdnca-node', 'etc/cdnca-edge-agent',
      'usr/lib/cdnca-edge-agent', 'usr/local/openresty', 'cdnca-edge-agent.service',
      'cdnca-edge-agent-helper.socket']) {
      assert.ok(result.stderr.includes(leftover), `leftover ${leftover} not listed:\n${result.stderr}`)
    }
    assert.match(result.stderr, /--reinstall/)
    // Nothing was removed.
    assert.ok(existsSync(join(value.root, 'var/lib/cdnca-node-install')))
    assert.ok(existsSync(join(value.root, 'usr/lib/systemd/system/cdnca-edge-agent.service')))
  } finally { rmSync(value.root, { recursive: true, force: true }) }
})

for (const fault of ['incomplete', 'same-name-unit', 'foreign-listener']) {
  test(`issue #20: --reinstall preserves the previous identity and backups on ${fault}`, () => {
    const h = hostFixture()
    try {
      previouslyInstalled(h)
      const id = h.file('etc/cdnca-edge-agent/identity/identity.json', 'old identity')
      const backup = h.file('var/lib/cdnca-edge-agent-backups/snapshot', 'old backup')
      const unit = fault === 'same-name-unit' && h.file('etc/systemd/system/cdnca-edge-agent.service', 'local unit')
      const busy = fault === 'foreign-listener' ? `preflight_listening_ports() { echo 443; }\nconflict_port_owners() { echo '443 other(pid=999999)'; }` : ''
      const result = h.run(`${hostStubs}\n${busy}\nREINSTALL=true\nassert_blank_host`)
      assert.notEqual(result.status, 0)
      assert.equal(readFileSync(id, 'utf8'), 'old identity')
      assert.equal(readFileSync(backup, 'utf8'), 'old backup')
      if (unit) assert.equal(readFileSync(unit, 'utf8'), 'local unit')
      assert.doesNotMatch(readFileSync(join(h.root, 'systemctl.log'), 'utf8'), /^(stop|mask|disable|restart) /m)
    } finally { rmSync(h.root, { recursive: true, force: true }) }
  })
}

test('issue #20: package checks and independent enrollment precede all service changes', () => {
  const body = script.slice(script.indexOf('\nreinstall_node() {'), script.indexOf('\nassert_blank_host() {'))
  const steps = ['flock -n 8', 'install_upgrade_trust', 'install_trust_material', 'download_agent', 'preflight_native_runtime',
    'reinstall_check_release', 'reinstall_paths plan', 'register_node', 'enroll "$NATIVE_STAGE/bin/edge-agent" "$pending/identity"',
    'reinstall_check_host', 'REINSTALL_SWITCH=true', 'systemctl stop', 'reinstall_paths save', 'activate_native_package',
    'setup_service', 'verify_agent_connected', 'install_state_add step=done', 'REINSTALL_SWITCH=false']
  let previous = -1
  for (const step of steps) {
    const pos = body.indexOf(step, previous + 1)
    assert.ok(pos > previous, step)
    previous = pos
  }
  assert.doesNotMatch(body, /kill -9|rm -rf|systemctl mask/)
  assert.doesNotMatch(source, /--arg credential "\$REGISTRATION_KEY"/)
  assert.equal(source.match(/printf '%s' "\$REGISTRATION_KEY" \| jq -Rs/g)?.length, 2)
})

test('issue #20: activation failure recovers even after a connection timeout requested INSTALL_KEEP', () => {
  const h = hostFixture()
  try {
    const result = h.run(`${hostStubs}
REINSTALL=true; REINSTALL_SWITCH=true; INSTALL_KEEP=true
reinstall_restore() { echo recovered; }
exit 73`)
    assert.equal(result.status, 73)
    assert.equal(result.stdout.trim(), 'recovered')
  } finally { rmSync(h.root, { recursive: true, force: true }) }
})

test('issue #20: --reinstall never removes foreign services or paths', () => {
  const value = hostFixture()
  try {
    previouslyInstalled(value)
    value.file('usr/lib/systemd/system/nginx.service', '[Unit]\n')
    mkdirSync(join(value.root, 'var/lib/site-runtime'), { recursive: true })
    const result = value.run(`${hostStubs}\nREINSTALL=true\nassert_blank_host`)
    assert.notEqual(result.status, 0)
    assert.match(result.stderr, /重装已停止/)
    assert.ok(result.stderr.includes('nginx.service'), result.stderr)
    assert.ok(result.stderr.includes('site-runtime'), result.stderr)
    // Refused before touching anything, own leftovers included.
    assert.ok(existsSync(join(value.root, 'usr/lib/systemd/system/nginx.service')))
    assert.ok(existsSync(join(value.root, 'var/lib/site-runtime')))
    assert.ok(existsSync(join(value.root, 'var/lib/cdnca-node-install')))
  } finally { rmSync(value.root, { recursive: true, force: true }) }
})

test('issue #20: a native link that no longer points into the native root is foreign', () => {
  const value = hostFixture()
  try {
    mkdirSync(join(value.root, 'usr/local'), { recursive: true })
    symlinkSync('/somewhere/else', join(value.root, 'usr/local/openresty'))
    const result = value.run(`${hostStubs}\nREINSTALL=true\nassert_blank_host`)
    assert.notEqual(result.status, 0)
    assert.match(result.stderr, /重装已停止/)
    assert.ok(lstatSync(join(value.root, 'usr/local/openresty')).isSymbolicLink())
  } finally { rmSync(value.root, { recursive: true, force: true }) }
})

test('--reinstall is a documented flag and conflicts with --resume', () => {
  const value = hostFixture()
  try {
    const parsed = value.run('parse_args --reinstall\nprintf %s "$REINSTALL"')
    assert.equal(parsed.status, 0, parsed.stderr)
    assert.equal(parsed.stdout, 'true')
    const conflict = value.run('parse_args --resume --reinstall')
    assert.notEqual(conflict.status, 0)
    assert.match(conflict.stderr, /cannot be combined/)
    assert.match(source, /^ {2}--reinstall {2,}/m)
  } finally { rmSync(value.root, { recursive: true, force: true }) }
})

test('an interrupted switch blocks another install even if all old paths have moved', () => {
  const h = hostFixture()
  try {
    const marker = h.file(`var/lib/cdnca-reinstall-${'a'.repeat(64)}/cdnca-move.123456789abc/switching`)
    const result = h.run(`${hostStubs}\nassert_blank_host`)
    assert.notEqual(result.status, 0)
    assert.match(result.stderr, /paths\.json/)
    assert.ok(existsSync(marker))
  } finally { rmSync(h.root, { recursive: true, force: true }) }
})

test('a package failure before unit creation can restore the previous installation', () => {
  const h = hostFixture()
  try {
    h.file('tx/switching')
    const result = h.run(`${hostStubs}
REINSTALL_TX="$ROOT/tx"
if [[ "$OSTYPE" == darwin* ]]; then
  mv() { [[ "$1" == -T && ! -d "$3" ]] && command mv "$2" "$3"; }
fi
systemctl() {
  case "$1" in
    stop) return 5 ;;
    show) echo inactive ;;
    start|daemon-reload|is-active) test -e "$ROOT/restored" ;;
    *) return 1 ;;
  esac
}
reinstall_paths() { test "$1" = restore && touch "$ROOT/restored"; }
reinstall_restore`)
    assert.equal(result.status, 0, result.stderr)
    assert.ok(existsSync(join(h.root, 'tx/rolled-back')))
  } finally { rmSync(h.root, { recursive: true, force: true }) }
})
