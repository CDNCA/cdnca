import assert from 'node:assert/strict'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'
import test from 'node:test'

const libraryPath = new URL('../scripts/lib/node-time-sync.sh', import.meta.url)
const library = () => readFileSync(libraryPath, 'utf8')

function fixture({ manager = 'systemd-timesyncd', config = '', extra = {}, invalid = false, restartFails = false,
  activeState = 'active', unitFileState = 'enabled', offset = '-4.5ms', oldSystemd = '', realParser = false, confinedParser = false,
  trackingSamples } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'cdnca-clock-'))
  for (const dir of ['bin', 'run/systemd/system', 'etc/chrony', 'etc/systemd/timesyncd.conf.d']) mkdirSync(join(root, dir), { recursive: true })
  mkdirSync(join(root, 'run/lock')); chmodSync(join(root, 'run/lock'), 0o1777)
  const units = typeof manager === 'string' ? [manager] : manager
  const configPath = join(root, 'etc/chrony/chrony.conf')
  if (config) writeFileSync(configPath, config)
  for (const [path, content] of Object.entries(extra)) {
    mkdirSync(join(root, path, '..'), { recursive: true })
    writeFileSync(join(root, path), content)
  }
  const calls = join(root, 'calls')
  writeFileSync(join(root, 'tracking-samples.json'), JSON.stringify(trackingSamples ?? null))
  const stubs = {
    systemctl: `#!/bin/sh
echo "systemctl $*" >> '${calls}'
case "$1" in
 show)
  case "$2" in ${units.map(u => `${u}.service`).join('|') || 'none.service'})
   echo "Id=$2"; echo LoadState=loaded; echo ActiveState=${activeState}; echo UnitFileState=${unitFileState} ;;
  *) echo "Id=$2"; echo LoadState=not-found; echo ActiveState=inactive; echo UnitFileState=disabled ;; esac ;;
 restart) ${restartFails ? 'exit 1' : ':'} ;;
esac
`,
    chronyd: `#!/bin/sh
echo "chronyd $*" >> '${calls}'
${confinedParser ? `python3 - "$3" <<'PY'
from pathlib import Path
import os, stat, sys
p=Path(sys.argv[1])
if p.parent != Path('${root}/etc/chrony'):
    print('AppArmor refuses a configuration outside /etc/chrony', file=sys.stderr)
    sys.exit(1)
s=p.lstat()
assert stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode) == 0o600 and s.st_uid == os.getuid() and s.st_nlink == 1
Path('${root}/candidate-path').write_text(str(p))
PY
exit $?
` : ''}
${realParser ? 'exec ' + process.env.CDNCA_REAL_CHRONYD + ' "$@"' : invalid ? 'exit 1' : 'exit 0'}
`,
    chronyc: `#!/bin/sh
echo "chronyc $*" >> '${calls}'
if [ "$1" = -c ]; then
 python3 - <<'PY'
from pathlib import Path
import json
root=Path('${root}')
counter=root/'tracking'
n=int(counter.read_text()) if counter.exists() else 0
counter.write_text(str(n+1))
samples=json.loads((root/'tracking-samples.json').read_text())
print(samples[min(n,len(samples)-1)] if samples else f'REF,192.0.2.1,2,{1796750000+n},0.001,0,0,0,0,0,0,0,1,Normal')
PY
fi
exit 0
`,
    timedatectl: `#!/bin/sh
echo "timedatectl $*" >> '${calls}'
if [ "$1" = timesync-status ]; then
 ${oldSystemd ? `python3 - <<'PY'
from pathlib import Path
import os
p=Path('${root}/var/lib/systemd/timesync/clock');p.parent.mkdir(parents=True,exist_ok=True);p.touch()
os.utime(p,(100000 if not Path('${root}/packets').exists() else ${oldSystemd === 'backward' ? '99900' : '100100'},)*2)
PY
 [ -f '${root}/packets' ] || echo 0 > '${root}/packets'
 exit 1` : ''}
 n=0; [ ! -f '${root}/packets' ] || n=$(cat '${root}/packets')
 echo $((n+1)) > '${root}/packets'
 echo "Packet count: $n"; echo 'Offset: ${offset}'
else echo NTPSynchronized=yes; fi
`,
  }
  for (const [name, content] of Object.entries(stubs)) {
    writeFileSync(join(root, 'bin', name), content)
    chmodSync(join(root, 'bin', name), 0o755)
  }
  return {
    root, configPath,
    run(wait = false, timeout = 0) {
      const result = spawnSync('/bin/sh', ['-c', 'umask 077\n' + library() + '\ncdnca_configure_time_sync "$1" "$2"', 'clock-test', root, wait ? 'wait' : ''], {
        detached: true, timeout, killSignal: 'SIGKILL', encoding: 'utf8', env: { ...process.env, PATH: join(root, 'bin') + ':/usr/bin:/bin:/usr/sbin:/sbin' },
      })
      if (result.error?.code === 'ETIMEDOUT') {
        try { process.kill(-result.pid, 'SIGKILL') } catch (error) { if (error.code !== 'ESRCH') throw error }
      }
      return result
    },
    calls: () => existsSync(calls) ? readFileSync(calls, 'utf8') : '',
    cleanup: () => rmSync(root, { recursive: true, force: true }),
  }
}

test('timesyncd persists bounded polling once and does not restart unchanged configuration', () => {
  const f = fixture()
  try {
    const a = f.run(); assert.equal(a.status, 0, a.stderr)
    const path = join(f.root, 'etc/systemd/timesyncd.conf.d/60-cdnca-clock.conf')
    assert.equal(readFileSync(path, 'utf8'), '[Time]\nPollIntervalMinSec=32\nPollIntervalMaxSec=64\n')
    const b = f.run(); assert.equal(b.status, 0, b.stderr)
    assert.equal(f.calls().split('systemctl restart systemd-timesyncd.service').length - 1, 1)
    assert.doesNotMatch(f.calls(), /disable|set-time|set-ntp/)
  } finally { f.cleanup() }
})

test('timesyncd can read a newly created configuration directory under the installer private umask', () => {
  const f = fixture()
  try {
    const directory = join(f.root, 'etc/systemd/timesyncd.conf.d')
    rmSync(directory, { recursive: true })
    const r = f.run(); assert.equal(r.status, 0, r.stderr)
    assert.equal(statSync(directory).mode & 0o777, 0o755)
    assert.equal(statSync(join(directory, '60-cdnca-clock.conf')).mode & 0o777, 0o644)
  } finally { f.cleanup() }
})

test('timesyncd refuses an administrator private directory without changing its permissions', () => {
  const f = fixture()
  try {
    const directory = join(f.root, 'etc/systemd/timesyncd.conf.d')
    chmodSync(directory, 0o700)
    const r = f.run(); assert.notEqual(r.status, 0); assert.match(r.stderr, /CLOCK_SYNC_POLICY_CONFLICT/)
    assert.equal(statSync(directory).mode & 0o777, 0o700)
    assert.ok(!existsSync(join(directory, '60-cdnca-clock.conf')))
    assert.doesNotMatch(f.calls(), /systemctl restart/)
  } finally { f.cleanup() }
})

test('chrony preserves comments, sources and authentication while covering included source files', () => {
  const source = '# keep this\nserver time.example key 42 maxpoll 10 iburst # source comment\ninclude /etc/chrony/conf.d/*.conf\nsourcedir /etc/chrony/sources.d\nmakestep 1 3 # old boot-only policy\n'
  const f = fixture({ manager: 'chrony', config: source, extra: {
    'etc/chrony/conf.d/custom.conf': 'pool pool.example nts minpoll 6 maxpoll 8\nkeyfile /etc/chrony/keys\n',
    'etc/chrony/sources.d/cloud.sources': 'server cloud.example iburst\n',
    'etc/chrony/keys': '42 SHA256 HEX:fixture-secret\n',
  } })
  try {
    const r = f.run(); assert.equal(r.status, 0, r.stderr)
    assert.equal(readFileSync(f.configPath, 'utf8'), source.replace('maxpoll 10', 'maxpoll 6').replace('makestep 1 3', 'makestep 30 -1'))
    assert.equal(readFileSync(join(f.root, 'etc/chrony/conf.d/custom.conf'), 'utf8'), 'pool pool.example nts minpoll 6 maxpoll 6\nkeyfile /etc/chrony/keys\n')
    assert.equal(readFileSync(join(f.root, 'etc/chrony/sources.d/cloud.sources'), 'utf8'), 'server cloud.example iburst maxpoll 6\n')
    assert.equal(readFileSync(join(f.root, 'etc/chrony/keys'), 'utf8'), '42 SHA256 HEX:fixture-secret\n')
    assert.doesNotMatch(r.stdout + r.stderr, /fixture-secret/)
    const again = f.run(); assert.equal(again.status, 0, again.stderr)
    assert.equal(f.calls().split('systemctl restart chrony.service').length - 1, 1)
  } finally { f.cleanup() }
})

for (const kind of ['ntpd', 'conflicting', 'absent']) {
  test(`an unsupported or ambiguous manager (${kind}) leaves host configuration alone`, () => {
    const manager = kind === 'conflicting' ? ['chrony', 'systemd-timesyncd'] : kind === 'absent' ? [] : 'ntpd'
    const original = 'server time.example iburst\n'
    const f = fixture({ manager, config: original })
    try {
      const r = f.run(); assert.notEqual(r.status, 0)
      assert.match(r.stderr, /CLOCK_SYNC_MANAGER_(UNSUPPORTED|CONFLICT|UNAVAILABLE)/)
      assert.equal(readFileSync(f.configPath, 'utf8'), original)
      assert.doesNotMatch(f.calls(), /systemctl (restart|enable|disable)/)
    } finally { f.cleanup() }
  })
}

test('chrony validation failure leaves every original file unchanged and does not restart', () => {
  const original = 'server time.example iburst\nmakestep 1 3\n'
  const f = fixture({ manager: 'chronyd', config: original, invalid: true })
  try {
    const r = f.run(); assert.notEqual(r.status, 0); assert.match(r.stderr, /CLOCK_SYNC_CONFIG_INVALID/)
    assert.equal(readFileSync(f.configPath, 'utf8'), original)
    assert.deepEqual(readdirSync(join(f.root, 'etc/chrony')), ['chrony.conf'])
    assert.doesNotMatch(f.calls(), /systemctl restart/)
  } finally { f.cleanup() }
})

test('confined chronyd reads a private candidate beside its configuration and the candidate is removed', () => {
  const f = fixture({ manager: 'chrony', config: 'server ntp.example iburst\n', confinedParser: true })
  try {
    const r = f.run(); assert.equal(r.status, 0, r.stderr)
    assert.equal(readFileSync(f.configPath, 'utf8'), 'server ntp.example iburst maxpoll 6\nmakestep 30 -1\n')
    assert.ok(!existsSync(readFileSync(join(f.root, 'candidate-path'), 'utf8')))
    assert.equal(f.calls().split('systemctl restart chrony.service').length - 1, 1)
  } finally { f.cleanup() }
})

test('chrony inline comments retain apostrophes and other literal punctuation', () => {
  const original = 'server time.example iburst # don\'t change "this" source\\\nmakestep 1 3 ; operator\'s policy\n'
  const f = fixture({ manager: 'chrony', config: original })
  try {
    const r = f.run(); assert.equal(r.status, 0, r.stderr)
    assert.equal(readFileSync(f.configPath, 'utf8'), original.replace('iburst #', 'iburst maxpoll 6 #').replace('makestep 1 3', 'makestep 30 -1'))
  } finally { f.cleanup() }
})

test('daemon restart failure restores exact previous configuration', () => {
  const original = 'pool time.example maxpoll 10\n'
  const f = fixture({ manager: 'chrony', config: original, restartFails: true })
  try {
    const r = f.run(); assert.notEqual(r.status, 0); assert.match(r.stderr, /CLOCK_SYNC_RESTART_FAILED/)
    assert.equal(readFileSync(f.configPath, 'utf8'), original)
  } finally { f.cleanup() }
})

test('symlinked configuration or included source is rejected before any write', () => {
  const f = fixture({ manager: 'chrony', config: 'include /etc/chrony/conf.d/*.conf\n' })
  try {
    mkdirSync(join(f.root, 'etc/chrony/conf.d'))
    writeFileSync(join(f.root, 'outside'), 'server time.example\n')
    symlinkSync(join(f.root, 'outside'), join(f.root, 'etc/chrony/conf.d/bad.conf'))
    const r = f.run(); assert.notEqual(r.status, 0); assert.match(r.stderr, /CLOCK_SYNC_UNSAFE_PATH/)
    assert.equal(readFileSync(join(f.root, 'outside'), 'utf8'), 'server time.example\n')
    assert.doesNotMatch(f.calls(), /systemctl restart/)
  } finally { f.cleanup() }
})

test('source intervals that cannot meet the policy are diagnosed without partial edits', () => {
  const original = 'server time.example minpoll 9 maxpoll 10\n'
  const f = fixture({ manager: 'chronyd', config: original })
  try {
    const r = f.run(); assert.notEqual(r.status, 0); assert.match(r.stderr, /CLOCK_SYNC_SOURCE_INTERVAL_CONFLICT/)
    assert.equal(readFileSync(f.configPath, 'utf8'), original)
  } finally { f.cleanup() }
})

test('one-file installer and signed refreshed packaging both carry and invoke clock recovery', () => {
  const installer = readFileSync(new URL('../scripts/install-node.sh', import.meta.url), 'utf8')
  const packaging = readFileSync(new URL('../agents/edge-agent/packaging/scripts/lib.sh', import.meta.url), 'utf8')
  const refresh = readFileSync(new URL('../agents/edge-agent/packaging/scripts/install.sh', import.meta.url), 'utf8')
  assert.ok(installer.includes(library()))
  assert.ok(packaging.includes(library()))
  assert.match(installer, /repair-clock[\s\S]*cdnca_prepare_time_sync/)
  assert.match(refresh, /configure_time_sync_after_refresh/)
  assert.match(packaging, /systemd-run[\s\S]*--configure-clock-sync/)
})

test('empty optional include patterns do not disable otherwise valid chrony configuration', () => {
  const f = fixture({ manager: 'chronyd', config: 'include /etc/chrony/conf.d/*.conf\nserver time.example iburst\n' })
  try { const r = f.run(); assert.equal(r.status, 0, r.stderr) } finally { f.cleanup() }
})

test('dynamic DHCP sources remain intact while persistent stepping permits later recovery', () => {
  const original = 'sourcedir /run/chrony-dhcp\nserver time.example iburst\n'
  const f = fixture({ manager: 'chrony', config: original, extra: { 'run/chrony-dhcp/cloud.sources': 'server dhcp.example iburst\n' } })
  try {
    const r = f.run(); assert.equal(r.status, 0, r.stderr); assert.match(r.stdout, /CLOCK_SYNC_CONFIGURED_DYNAMIC_POLL_UNCHANGED/)
    assert.equal(readFileSync(f.configPath, 'utf8'), original.replace('iburst\n', 'iburst maxpoll 6\n') + 'makestep 30 -1\n')
    assert.equal(readFileSync(join(f.root, 'run/chrony-dhcp/cloud.sources'), 'utf8'), 'server dhcp.example iburst\n')
    assert.match(f.calls(), /systemctl restart chrony.service/)
  } finally { f.cleanup() }
})

test('fresh synchronization waits for a new daemon packet despite an old synchronized flag', () => {
  const f = fixture()
  try {
    const r = f.run(true); assert.equal(r.status, 0, r.stderr)
    assert.ok(f.calls().split('timedatectl timesync-status').length > 2)
    assert.doesNotMatch(f.calls(), /NTPSynchronized/)
  } finally { f.cleanup() }
})

test('chrony bootstrap waits for a new tracking reference without restarting again', () => {
  const f = fixture({ manager: 'chrony', config: 'server ntp.example iburst\n' })
  try {
    const r = f.run(true, 8000); assert.equal(r.status, 0, r.stderr)
    assert.match(f.calls(), /chronyc burst 1\/2/)
    assert.ok(f.calls().split('chronyc -c tracking').length > 2)
    assert.equal(f.calls().split('systemctl restart chrony.service').length - 1, 1)
  } finally { f.cleanup() }
})

for (const [name, reference, offset, leap] of [
  ['old reference', 1796750000, '0.001', 'Normal'],
  ['remaining offset', 1796750001, '205', 'Normal'],
  ['unsynchronized leap', 1796750001, '0.001', 'Not synchronised'],
]) {
  test(`chrony rejects ${name} until a fresh settled Normal sample arrives at the same stratum`, () => {
    const row = (ref, remaining, status) => `REF,192.0.2.1,2,${ref},${remaining},0,0,0,0,0,0,0,1,${status}`
    const f = fixture({ manager: 'chrony', config: 'server ntp.example iburst\n', trackingSamples: [
      row(1796750000, '0.001', 'Normal'), row(reference, offset, leap), row(1796750002, '0.001', 'Normal'),
    ] })
    try {
      const r = f.run(true, 8000); assert.equal(r.status, 0, r.stderr)
      assert.equal(readFileSync(join(f.root, 'tracking'), 'utf8'), '3')
    } finally { f.cleanup() }
  })
}

for (const manager of ['apt-get', 'dnf', 'yum']) {
  test(`first install with no daemon provisions only one official ${manager} chrony package`, () => {
    const root = mkdtempSync(join(tmpdir(), 'cdnca-clock-package-'))
    try {
      const log = join(root, 'calls')
      for (const name of [manager, 'systemctl']) {
        writeFileSync(join(root, name), `#!/bin/sh\nprintf '%s\\n' '${name}'" $*" >> '${log}'\n`)
        chmodSync(join(root, name), 0o755)
      }
      const script = library() + '\ncount=0\ncdnca_configure_time_sync() { count=$((count+1)); [ "$count" -gt 1 ] || return 12; }\ncdnca_prepare_time_sync'
      const r = spawnSync('/bin/sh', ['-c', script], { encoding: 'utf8', env: { PATH: root } })
      assert.equal(r.status, 0, r.stderr)
      const calls = readFileSync(log, 'utf8')
      assert.match(calls, new RegExp(manager + ' .*install.* chrony'))
      assert.equal(calls.split('systemctl enable --now ' + (manager === 'apt-get' ? 'chrony' : 'chronyd') + '.service').length - 1, 1)
      assert.doesNotMatch(calls, /disable|ntpd|timesyncd/)
    } finally { rmSync(root, { recursive: true, force: true }) }
  })
}

for (const offset of ['+0', '-0', '0', '-42us', '+3µs', '+2μs']) {
  test(`fresh synchronization accepts the daemon offset ${offset}`, () => {
    const f = fixture({ offset })
    try { const r = f.run(true); assert.equal(r.status, 0, r.stderr) } finally { f.cleanup() }
  })
}

for (const oldSystemd of ['forward', 'backward']) {
  test(`systemd237 waits for a new marker when time steps ${oldSystemd}`, () => {
    const f = fixture({ oldSystemd })
    try { const r = f.run(true); assert.equal(r.status, 0, r.stderr) } finally { f.cleanup() }
  })
}

test('the canonical /var/run to /run alias permits preserved DHCP sources', () => {
  const f = fixture({ manager: 'chrony', config: 'sourcedir /var/run/chrony-dhcp\nserver time.example iburst\n', extra: {
    'run/chrony-dhcp/cloud.sources': 'server dhcp.example maxpoll 10\n',
  } })
  try {
    mkdirSync(join(f.root, 'var')); symlinkSync('/run', join(f.root, 'var/run'))
    const r = f.run(); assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /DYNAMIC_POLL_UNCHANGED/)
    assert.equal(readFileSync(join(f.root, 'run/chrony-dhcp/cloud.sources'), 'utf8'), 'server dhcp.example maxpoll 10\n')
  } finally { f.cleanup() }
})

test('the real chrony parser accepts the flattened preserved-source candidate', { skip: !process.env.CDNCA_REAL_CHRONYD }, () => {
  const f = fixture({ manager: 'chronyd', realParser: true, config: 'server ntp.example iburst maxpoll 10\ninclude /etc/chrony/conf.d/*.conf\nmakestep 1 3\n', extra: {
    'etc/chrony/conf.d/custom.conf': 'pool other.example minpoll 6 iburst\n',
  } })
  try { const r = f.run(); assert.equal(r.status, 0, r.stderr) } finally { f.cleanup() }
})

test('masked daemon is not silently enabled or replaced', () => {
  const f = fixture({ unitFileState: 'masked' })
  try {
    const r = f.run(); assert.notEqual(r.status, 0); assert.match(r.stderr, /CLOCK_SYNC_MANAGER_DISABLED/)
    assert.doesNotMatch(f.calls(), /systemctl (restart|enable|disable)/)
  } finally { f.cleanup() }
})

test('inactive enabled daemon starts without rewriting an unchanged configuration', () => {
  const f = fixture({ activeState: 'inactive', extra: {
    'etc/systemd/timesyncd.conf.d/60-cdnca-clock.conf': '[Time]\nPollIntervalMinSec=32\nPollIntervalMaxSec=64\n',
  } })
  try {
    const r = f.run(); assert.equal(r.status, 0, r.stderr)
    assert.match(f.calls(), /systemctl start systemd-timesyncd.service/)
    assert.doesNotMatch(f.calls(), /systemctl restart/)
  } finally { f.cleanup() }
})

test('later timesyncd administrator override is diagnosed before writing', () => {
  const f = fixture({ extra: { 'etc/systemd/timesyncd.conf.d/99-custom.conf': '[Time]\nPollIntervalMaxSec=2048\n' } })
  try {
    const r = f.run(); assert.notEqual(r.status, 0); assert.match(r.stderr, /CLOCK_SYNC_POLICY_CONFLICT/)
    assert.ok(!existsSync(join(f.root, 'etc/systemd/timesyncd.conf.d/60-cdnca-clock.conf')))
    assert.doesNotMatch(f.calls(), /systemctl restart/)
  } finally { f.cleanup() }
})

test('valid timesyncd min/h/span syntax is retained while effective polling stays bounded', () => {
  const f = fixture({ extra: { 'etc/systemd/timesyncd.conf.d/99-custom.conf': '[Time]\nPollIntervalMinSec=0.5min\nPollIntervalMaxSec=1min 4s\n' } })
  try { const r = f.run(); assert.equal(r.status, 0, r.stderr) } finally { f.cleanup() }
})

test('clock recovery precedes the first remote time check and registration', () => {
  const source = readFileSync(new URL('../scripts/install-node.sh', import.meta.url), 'utf8')
  const main = source.slice(source.indexOf('\n  parse_args "$@"', source.indexOf('\nmain() {')))
  assert.ok(main.indexOf('run_preflight') < main.indexOf('assert_blank_host'))
  assert.ok(main.indexOf('install_dependencies') < main.indexOf('cdnca_prepare_time_sync'))
  assert.ok(main.indexOf('cdnca_prepare_time_sync') < main.indexOf('check_control_clock_after_sync'))
  assert.ok(main.indexOf('check_control_clock_after_sync') < main.indexOf('load_console_defaults'))
})
