import assert from 'node:assert/strict'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { spawnSync } from './helpers/large-bash-script.mjs'
import test from 'node:test'

// issue #20 / PR #22 review: the read-only first step. Moving a node that
// already ran the agent to a new control plane failed five times because
// each run reported one leftover (ports, then a path, then a service).
// The installer now collects every conflict -- busy ports, services and
// paths, own vs foreign -- and lists them all in one run, without
// modifying the host. The summary labels ownership and what to check next;
// it never suggests killing by port or deleting everything listed, because
// a port/path alone cannot tell whether cleanup is safe (an online node
// must be drained and have a recoverable copy first). On --resume, the
// previous attempt's own listeners (identity kept, services started, only
// the Gateway connection missing) must not block the resume, while a
// foreign or unidentified listener still refuses it.
const source = readFileSync(new URL('../scripts/install-node.sh', import.meta.url), 'utf8')
const script = source.replace(/^main "\$@"\s*$/m, '')

function fixture() {
  const root = mkdtempSync(join(tmpdir(), 'cdnca-node-conflict-'))
  let isolated = script.replaceAll('"/sys/fs/cgroup', '"$ROOT/sys/fs/cgroup')
  for (const prefix of ['/usr/local', '/etc', '/opt', '/var/lib', '/var/log', '/run', '/usr/sbin/nginx', '/proc']) {
    isolated = isolated.replace(new RegExp(`${prefix}(?=/|["'\\s;}]|$)`, 'g'), join(root, prefix.slice(1)))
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
// root; every call is logged so read-only behaviour can be asserted.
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
    'var/lib/cdnca-edge-agent-backups', 'var/lib/cdnca-edge-agent-packaging',
    'var/lib/cdnca-edge-agent-helper']) {
    mkdirSync(join(value.root, dir), { recursive: true })
  }
  value.file('usr/libexec/cdnca-edge-agent-helper')
  mkdirSync(join(value.root, 'usr/local/share'), { recursive: true })
  symlinkSync(join(value.root, 'opt/cdnca-node/current/runtime/openresty'), join(value.root, 'usr/local/openresty'))
  symlinkSync(join(value.root, 'opt/cdnca-node/current/lua/share/cdnca'), join(value.root, 'usr/local/share/cdnca'))
  mkdirSync(join(value.root, 'opt/cdnca'), { recursive: true })
  symlinkSync(join(value.root, 'opt/cdnca-node/current/lua/l4geo'), join(value.root, 'opt/cdnca/l4geo'))
  for (const unit of ['cdnca-edge-agent.service', 'cdnca-edge-agent-helper.service', 'cdnca-edge-agent-helper.socket']) {
    value.file(`usr/lib/systemd/system/${unit}`, '[Unit]\n')
  }
}

test('issue #20: the gate lists every conflict in one run, refuses, and modifies nothing', () => {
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
    // Ownership + next checks; --reinstall is offered for moving this host,
    // with drain/copy warnings, but no manual mask/kill/delete guidance.
    assert.match(result.stderr, /归属：CDNCA|owner: CDNCA/)
    assert.match(result.stderr, /下一步核对|next checks/)
    assert.match(result.stderr, /排流.*可恢复副本|drained.*recoverable copy/)
    assert.match(result.stderr, /仅凭端口\/路径不能判断能否清理|port or path alone cannot tell/)
    assert.match(result.stderr, /install-node\.sh check.*重装此节点.*空白.*旧证书.*--reinstall/)
    assert.doesNotMatch(result.stderr, /systemctl mask|systemctl stop|结束占用|删除上方全部|手动停止\/删除|delete every|end leftover/)
    // Read-only: nothing removed, systemctl only queried.
    assert.ok(existsSync(join(value.root, 'var/lib/cdnca-node-install')))
    assert.ok(existsSync(join(value.root, 'usr/lib/systemd/system/cdnca-edge-agent.service')))
    const log = readFileSync(join(value.root, 'systemctl.log'), 'utf8')
    assert.ok(log.split('\n').every((line) => line === '' || line.startsWith('show ')), log)
  } finally { rmSync(value.root, { recursive: true, force: true }) }
})

test('issue #20: busy ports still show service and path conflicts, with owners', () => {
  const value = hostFixture()
  try {
    previouslyInstalled(value)
    const stubs = hostStubs.replace('preflight_listening_ports() { :; }',
      `preflight_listening_ports() { printf '80\\n443\\n18080\\n'; }
ss() { printf 'LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("openresty",pid=4242,fd=7))\\nLISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("openresty",pid=4242,fd=17))\\n'; }`)
    const result = value.run(`${stubs}\nconflict_collect\nconflict_report`)
    assert.equal(result.status, 0, result.stderr)
    assert.match(result.stderr, /80/)
    assert.match(result.stderr, /openresty\(pid=4242\)/)
    // No /proc evidence for the owner in this fixture: labelled unconfirmed,
    // not guessed from the process name.
    assert.match(result.stderr, /归属：未能确认|owner: unconfirmed/)
    assert.match(result.stderr, /18080/)
    // The port conflict does not hide the rest of the summary.
    assert.ok(result.stderr.includes('cdnca-edge-agent.service'), result.stderr)
    assert.ok(result.stderr.includes('cdnca-node-install'), result.stderr)
  } finally { rmSync(value.root, { recursive: true, force: true }) }
})

test('issue #20: a clean host passes the gate', () => {
  const value = hostFixture()
  try {
    const result = value.run(`${hostStubs}\nassert_blank_host\nprintf passed`)
    assert.equal(result.status, 0, result.stderr)
    assert.match(result.stdout, /passed$/)
  } finally { rmSync(value.root, { recursive: true, force: true }) }
})

test('issue #20: foreign services and paths are listed separately from own leftovers', () => {
  const value = hostFixture()
  try {
    previouslyInstalled(value)
    value.file('usr/lib/systemd/system/nginx.service', '[Unit]\n')
    mkdirSync(join(value.root, 'var/lib/site-runtime'), { recursive: true })
    const result = value.run(`${hostStubs}\nassert_blank_host`)
    assert.notEqual(result.status, 0)
    assert.match(result.stderr, /首次安装已停止/)
    assert.match(result.stderr, /服务 \[归属：非 CDNCA\] nginx\.service|service \[owner: not CDNCA\] nginx\.service/)
    assert.ok(result.stderr.includes('site-runtime'), result.stderr)
    // Own leftovers are still listed alongside, and nothing was touched.
    assert.ok(result.stderr.includes('cdnca-node-install'), result.stderr)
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
    const result = value.run(`${hostStubs}\nassert_blank_host`)
    assert.notEqual(result.status, 0)
    assert.match(result.stderr, /首次安装已停止/)
    assert.match(result.stderr, /路径 \[归属：非 CDNCA\] .*usr\/local\/openresty|path \[owner: not CDNCA\] .*usr\/local\/openresty/)
  } finally { rmSync(value.root, { recursive: true, force: true }) }
})

// A half install that already enrolled and started its services, missing
// only the Gateway connection: install record unfinished, identity kept.
function resumableInstalled(value) {
  previouslyInstalled(value)
  value.file('var/lib/cdnca-node-install/state', 'schema=cdnca.node-install-state/v1\nstep=packaged\n')
  value.file('etc/cdnca-edge-agent/identity/identity.json', '{"version":1,"node_id":"n"}')
}
// Redirect /proc in the isolated script, not through an installer environment override.
function fakeProc(value, pid, exe, cgroup) {
  mkdirSync(join(value.root, 'proc', String(pid)), { recursive: true })
  if (exe.startsWith(`${value.root}/`)) value.file(exe.slice(value.root.length + 1))
  symlinkSync(exe, join(value.root, 'proc', String(pid), 'exe'))
  writeFileSync(join(value.root, 'proc', String(pid), 'cgroup'), cgroup)
}
function listeningStubs(ports, ssLines) {
  return hostStubs.replace('preflight_listening_ports() { :; }',
    `preflight_listening_ports() { printf '${ports.map((port) => `${port}\\n`).join('')}'; }\n` +
    `ss() { echo ss >>"$ROOT/calls"; printf '${ssLines.map((line) => `${line}\\n`).join('')}'; }`)
}
const ssLine = (port, name, pid) =>
  `LISTEN 0 511 0.0.0.0:${port} 0.0.0.0:* users:(("${name}",pid=${pid},fd=7))`

test('PR #24 review: --resume with kept identity is not blocked by its own listeners', () => {
  const value = hostFixture()
  try {
    resumableInstalled(value)
    // OpenResty (owned by the Agent) on 80/443/18080, the Agent itself on
    // 18443: executables under the native/package roots, Agent cgroup.
    fakeProc(value, 4242, join(value.root, 'opt/cdnca-node/current/runtime/openresty/nginx/sbin/nginx'),
      '0::/system.slice/cdnca-edge-agent.service\n')
    fakeProc(value, 4243, join(value.root, 'usr/lib/cdnca-edge-agent/current/edge-agent'),
      '0::/system.slice/cdnca-edge-agent.service\n')
    const stubs = listeningStubs([80, 443, 18080, 18443],
      [ssLine(80, 'openresty', 4242), ssLine(443, 'openresty', 4242),
        ssLine(18080, 'openresty', 4242), ssLine(18443, 'edge-agent', 4243)])
    const result = value.run(`${stubs}\nRESUME=true\nassert_blank_host\nprintf passed`)
    assert.equal(result.status, 0, result.stderr)
    assert.match(result.stdout, /passed$/)
    assert.equal(readFileSync(join(value.root, 'calls'), 'utf8'), 'ss\n')
    // The kept identity is untouched.
    assert.equal(readFileSync(join(value.root, 'etc/cdnca-edge-agent/identity/identity.json'), 'utf8'),
      '{"version":1,"node_id":"n"}')
  } finally { rmSync(value.root, { recursive: true, force: true }) }
})

test('PR #24 review: --resume still refuses a foreign listener, identity kept', () => {
  const value = hostFixture()
  try {
    resumableInstalled(value)
    fakeProc(value, 4242, join(value.root, 'opt/cdnca-node/current/runtime/openresty/nginx/sbin/nginx'),
      '0::/system.slice/cdnca-edge-agent.service\n')
    // A third-party nginx holds 80 while this node's own OpenResty holds 443.
    fakeProc(value, 9999, join(value.root, 'bin/nginx'), '0::/system.slice/nginx.service\n')
    const stubs = listeningStubs([80, 443], [ssLine(80, 'nginx', 9999), ssLine(443, 'openresty', 4242)])
    const result = value.run(`${stubs}\nRESUME=true\nassert_blank_host`)
    assert.notEqual(result.status, 0)
    assert.match(result.stderr, /续装已停止/)
    assert.match(result.stderr, /端口占用 80.*归属：非 CDNCA.*nginx\(pid=9999\)|port in use 80.*owner: not CDNCA.*nginx\(pid=9999\)/)
    assert.ok(existsSync(join(value.root, 'etc/cdnca-edge-agent/identity/identity.json')))
  } finally { rmSync(value.root, { recursive: true, force: true }) }
})

test('PR #24 review: --resume refuses a listener whose owner cannot be confirmed', () => {
  const value = hostFixture()
  try {
    resumableInstalled(value)
    const stubs = listeningStubs([80], ['LISTEN 0 511 0.0.0.0:80 0.0.0.0:*'])
    const result = value.run(`${stubs}\nRESUME=true\nassert_blank_host`)
    assert.notEqual(result.status, 0)
    assert.match(result.stderr, /续装已停止/)
    assert.match(result.stderr, /归属：未能确认|owner: unconfirmed/)
    assert.ok(existsSync(join(value.root, 'etc/cdnca-edge-agent/identity/identity.json')))
  } finally { rmSync(value.root, { recursive: true, force: true }) }
})

test('a failed preflight leaves existing systemd overrides and the finished record intact', () => {
  const value = hostFixture()
  try {
    const dropIn = value.file('etc/systemd/system/cdnca-edge-agent.service.d/zz-cdnca-systemd-compat.conf', 'keep')
    const state = value.file('var/lib/cdnca-node-install/state', 'schema=cdnca.node-install-state/v1\nstep=done\n')
    const result = value.run(`${hostStubs}\nassert_blank_host`)
    assert.notEqual(result.status, 0)
    assert.equal(readFileSync(dropIn, 'utf8'), 'keep')
    assert.match(readFileSync(state, 'utf8'), /step=done/)
    assert.doesNotMatch(result.stderr, /--resume/)
  } finally { rmSync(value.root, { recursive: true, force: true }) }
})

for (const [sourceName, extra, expected] of [
  ['another process sharing the socket', ',("nginx",pid=9999,fd=7)', /非 CDNCA.*9999/],
  ['an unidentified IPv6 listener', '\nLISTEN 0 511 [::]:80 [::]:*', /未能确认/],
  ['a partial second owner', ',("nginx",fd=9)', /未能确认/],
]) {
  test(`resume refuses ${sourceName} even when the first PID belongs to this node`, () => {
    const value = hostFixture()
    try {
      resumableInstalled(value)
      const cgroup = '0::/system.slice/cdnca-edge-agent.service\n'
      fakeProc(value, 4242, join(value.root, 'usr/lib/cdnca-edge-agent/current/edge-agent'), cgroup)
      fakeProc(value, 9999, join(value.root, 'usr/sbin/unrelated'), cgroup)
      const own = ssLine(80, 'edge-agent', 4242)
      const line = extra.startsWith(',') ? own.slice(0, -1) + extra + ')' : own + extra
      const result = value.run(`${listeningStubs([80], [line])}\nRESUME=true\nassert_blank_host`)
      assert.notEqual(result.status, 0)
      assert.match(result.stderr, expected)
      assert.doesNotMatch(result.stderr, /加上 --resume/)
    } finally { rmSync(value.root, { recursive: true, force: true }) }
  })
}

test('resume refuses an unreadable unit even if its name matches the Agent', () => {
  const value = hostFixture()
  try {
    resumableInstalled(value)
    const stubs = hostStubs.replace('if [[ "$1" == show ]]', '[[ "$2" != cdnca-edge-agent.service ]] || return 1\n  if [[ "$1" == show ]]')
    const result = value.run(`${stubs}\nRESUME=true\nassert_blank_host`)
    assert.notEqual(result.status, 0)
    assert.match(result.stderr, /未能确认.*cdnca-edge-agent\.service/)
  } finally { rmSync(value.root, { recursive: true, force: true }) }
})

test('resume detects local unit overrides before doing any installation work', () => {
  const value = hostFixture()
  try {
    resumableInstalled(value)
    const override = value.file('etc/systemd/system/cdnca-edge-agent.service', 'other service')
    const result = value.run(`${hostStubs}\nINSTALL_LANG=en\nRESUME=true\nassert_blank_host`)
    assert.notEqual(result.status, 0)
    assert.match(result.stderr, /owner: not CDNCA.*cdnca-edge-agent\.service/)
    assert.equal(readFileSync(override, 'utf8'), 'other service')
  } finally { rmSync(value.root, { recursive: true, force: true }) }
})

for (const fault of ['active', 'idle', 'failed', 'activating', 'auto-restart', 'bad-exit', 'restart', 'main-pid', 'control-pid', 'residual',
  'foreign-trigger', 'read-failed', 'missing-value', 'drop-in', 'unreadable-drop-in', 'socket-off', 'socket-disabled',
  'socket-not-listening', 'agent-off', 'helper-busy', 'wrong-exe', 'helper-transaction', 'unloaded', 'second-check-busy']) {
  test(`issue #20: --reinstall checks the complete node and socket activation on ${fault}`, () => {
    const h = hostFixture()
    try {
      previouslyInstalled(h)
      h.file('etc/cdnca-edge-agent/identity/identity.json', 'retained')
      h.file('opt/cdnca-node/current/runtime/openresty/nginx/sbin/nginx')
      const hash = 'a'.repeat(64)
      h.file('var/lib/cdnca-node-install/state', `schema=cdnca.node-install-state/v1\nmanifest_sha256=${hash}\nstep=packaged\nstep=done\n`)
      h.file('opt/cdnca-node/current/release.manifest.json')
      for (const path of ['dynroute/acme', 'dynroute/shared', 'dynroute/state', 'cdnca-edge-agent-backups/active-state', 'cdnca-edge-agent-helper/transactions']) {
        mkdirSync(join(h.root, 'var/lib', path), { recursive: true })
      }
      if (fault === 'helper-transaction') h.file('var/lib/cdnca-edge-agent-helper/transactions/pending')
      const group = 'sys/fs/cgroup/system.slice/cdnca-edge-agent-helper.service'
      const active = ['active', 'helper-busy', 'wrong-exe'].includes(fault)
      fakeProc(h, 111, h.file('usr/lib/cdnca-edge-agent/current/edge-agent'), '')
      h.file('sys/fs/cgroup/system.slice/cdnca-edge-agent.service/cgroup.procs', '111\n')
      const binary = h.file('usr/libexec/cdnca-edge-agent-helper')
      if (active) {
        fakeProc(h, 222, fault === 'wrong-exe' ? h.file('foreign') : binary, '')
        h.file(`${group}/cgroup.procs`, fault === 'helper-busy' ? '222\n333\n' : '222\n')
      } else if (fault === 'residual') h.file(`${group}/cgroup.events`, 'populated 1\n')
      chmodSync(binary, 0o555)
      const result = h.run(`${hostStubs}
ss() { :; }
readlink() { if [[ "$1" == "$NATIVE_ROOT/current" ]]; then echo releases/${hash}; else command readlink "$1"; fi; }
sha256sum() { echo ${hash}; }
systemctl() {
  printf '%s\\n' "$*" >>"$ROOT/systemctl.log"
  local unit=$2 key="\${4:-}" helper=cdnca-edge-agent-helper.service socket=cdnca-edge-agent-helper.socket
  case "$1" in
    is-enabled) [[ "$3:$FAULT" != "$socket:socket-disabled" ]]; return ;;
    is-active) [[ "$3:$FAULT" != "$socket:socket-off" && "$3:$FAULT" != "cdnca-edge-agent.service:agent-off" ]] &&
      [[ "$3" != "$helper" || "$ACTIVE" == yes ]] || return 3; return ;;
    show) ;;
    *) return 1 ;;
  esac
  if [[ "$3" == --property=LoadState ]]; then
    if [[ -f "$SYSTEMD_PACKAGE_DIR/$unit" ]]; then echo loaded; else echo not-found; fi
    return
  fi
  case "$key" in
    DropInPaths,*)
      echo "FragmentPath=$SYSTEMD_PACKAGE_DIR/$unit"
      echo NeedDaemonReload=no
      if [[ "$unit:$FAULT" == "$helper:unloaded" ]]; then echo LoadState=error; else echo LoadState=loaded; fi
      if [[ "$unit:$FAULT" == "$helper:drop-in" ]]; then echo DropInPaths=/etc/override; else echo DropInPaths=; fi
      [[ "$unit:$FAULT" != "$helper:unreadable-drop-in" ]] ;;
    ControlGroup) echo "/system.slice/$unit" ;;
    MainPID) if [[ "$unit" != "$helper" ]]; then echo 111; elif [[ "$ACTIVE" == yes ]]; then echo 222; else echo 0; fi ;;
    SubState) if [[ "$FAULT" == socket-not-listening ]]; then echo running; else echo listening; fi ;;
    ActiveState,*)
      [[ "$unit" == "$helper" ]] || return 1
      echo "ActiveState=\${FX_ACTIVE_STATE:-inactive}"
      echo "SubState=\${FX_SUB_STATE:-dead}"
      echo "Result=\${FX_RESULT:-success}"
      echo "MainPID=\${FX_PID:-0}"
      echo "ControlPID=\${FX_CONTROL_PID:-0}"
      echo "NRestarts=\${FX_RESTARTS:-0}"
      echo "TriggeredBy=\${FX_TRIGGER:-$socket}"
      if [[ "$FAULT" != missing-value ]]; then echo "ExecMainStatus=\${FX_EXIT:-0}"; fi
      [[ "$FAULT" != read-failed ]] ;;
    *) return 1 ;;
  esac
}
REINSTALL=true
assert_blank_host
if [[ "$FAULT" == second-check-busy ]]; then FX_PID=222; fi
conflict_collect
reinstall_check_host`, {
        FAULT: fault, ACTIVE: active ? 'yes' : 'no',
        FX_ACTIVE_STATE: fault === 'activating' ? 'activating' : 'inactive', FX_RESULT: fault === 'failed' ? 'exit-code' : 'success',
        FX_SUB_STATE: fault === 'auto-restart' ? 'auto-restart' : 'dead',
        FX_PID: fault === 'main-pid' ? '222' : '0', FX_CONTROL_PID: fault === 'control-pid' ? '333' : '0',
        FX_RESTARTS: fault === 'restart' ? '1' : '0', FX_EXIT: fault === 'bad-exit' ? '1' : '0',
        FX_TRIGGER: fault === 'foreign-trigger' ? 'other.socket' : '',
      })
      assert.equal(result.status, ['idle', 'active'].includes(fault) ? 0 : 1, result.stderr)
      const calls = readFileSync(join(h.root, 'systemctl.log'), 'utf8').trim().split('\n')
      assert.ok(calls.every(line => /^(show|is-active|is-enabled) /.test(line)), calls.join('\n'))
      if (result.status === 0 || fault === 'second-check-busy') {
        assert.equal(calls.filter(line => line === 'is-enabled --quiet cdnca-edge-agent-helper.socket').length, result.status === 0 ? 2 : 1)
      }
      assert.equal(readFileSync(join(h.root, 'etc/cdnca-edge-agent/identity/identity.json'), 'utf8'), 'retained')
    } finally { rmSync(h.root, { recursive: true, force: true }) }
  })
}
