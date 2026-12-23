import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

const source = readFileSync(new URL('../scripts/install-control.sh', import.meta.url), 'utf8')
function block(name) {
  const value = source.match(new RegExp(`^${name}\\(\\) \\{[\\s\\S]*?^\\}`, 'm'))?.[0]
  assert.ok(value, `missing ${name}`)
  return value
}

test('migrate-from is dispatched before the fresh-install argument parser', () => {
  const main = block('main')
  // origin-auth（c3 F4）、upgrade（本机升级）、enable-gateway-access（918327477）、--cleanup-failed（AUDIT-1029 ①-12）与 --mode gateway (ADR 0013 GW-10) are the only other dispatches before parse_args.
  assert.match(main, /^main\(\) \{\n  install_lang_init "\$@"\n  set -- \$\{INSTALL_ARGS\[@\]\+"\$\{INSTALL_ARGS\[@\]\}"\}\n  \[ "\$\{1:-\}" != origin-auth \] \|\| \{ shift; origin_auth_main "\$@"; return; \}\n  \[ "\$\{1:-\}" != migrate-from \] \|\| \{ shift; migrate_main "\$@"; return; \}\n  \[ "\$\{1:-\}" != upgrade \] \|\| \{ shift; upgrade_main "\$@"; return; \}\n  \[ "\$\{1:-\}" != enable-gateway-access \] \|\| \{ shift; gateway_access_main "\$@"; return; \}\n  \[ "\$\{1:-\}" != --cleanup-failed \] \|\| \{ shift; cleanup_failed_main "\$@"; return; \}\n  ! gateway_mode_requested "\$@" \|\| \{ INSTALL_MODE=gateway; gateway_main "\$@"; return; \}\n  parse_args "\$@"/)
})

test('fresh installs keep the dependency installer and enable the backup agent', () => {
  const main = block('main')
  assert.ok(main.indexOf('setup_backup_agent') > main.indexOf('verify_native_plan_source'))
  assert.ok(main.indexOf('setup_backup_agent') < main.indexOf('print_gateway_ports'))
  const setup = block('setup_backup_agent')
  assert.match(setup, /support\/install-ubuntu-dependencies\.sh/)
  assert.match(setup, /native-backup install-units/)
  // The keys exist before the timer can start the agent (first-use race, 73 on 10-24).
  assert.ok(setup.indexOf('native-backup fingerprint') < setup.indexOf('native-backup install-units'))
})

test('migration orders freeze, transfer, restore and verification and fences the source after dispatch', () => {
  const migrate = block('migrate_main')
  const order = ['assert_fresh_installation', 'native-backup status', 'run_preflight', 'release.manifest.json',
    'install-ubuntu-dependencies.sh" install', 'new-identity', 'create --reason migration --hold', 'tar -C', 'native-backup restore',
    'verify-migration']
  let last = -1
  for (const step of order) {
    const at = migrate.indexOf(step, last + 1)
    assert.ok(at > last, `${step} out of order`)
    last = at
  }
  // The copied binary must match the old host's signed release manifest.
  assert.match(migrate, /select\(\.path == "bin\/control-api"\) \| \.sha256/)
  const restore = migrate.slice(migrate.indexOf('native-backup restore'))
  assert.match(migrate, /migrate_rollback; fail 'bundle transfer failed'/)
  assert.doesNotMatch(restore, /migrate_rollback|was compensated|native-backup unfreeze/)
  assert.ok(migrate.indexOf('ngx_http_brotli_static_module') < migrate.indexOf('create --reason migration --hold'))
  // The new host never generates identity or activates.
  assert.doesNotMatch(migrate, /generate_identity|activate|prepare_database|configure_clickhouse|install-rustfs/)
})

test('an IP Gateway is announced before the freeze and moved by the restore (migrate-ip)', () => {
  const migrate = block('migrate_main')
  const announce = migrate.indexOf('native-backup announce-gateway --host $gateway_host')
  assert.ok(announce > 0, 'announce-gateway missing')
  assert.ok(announce < migrate.indexOf('create --reason migration --hold'), 'announce must run before the freeze')
  assert.match(migrate, /native-backup restore[\s\S]*\$\{gateway_args\[@\]\+"\$\{gateway_args\[@\]\}"\}/)
  const host = block('migrate_gateway_host')
  // A domain Gateway follows the DNS switch: only IP endpoints are moved.
  assert.match(host, /\^\[0-9\]\+\(\\\.\[0-9\]\+\)\{3\}\$/)
  assert.match(host, /CDNCA_GATEWAY_AGENT_PUBLIC_ENDPOINT/)
  assert.match(source, /--gateway-host\) need_value "\$@"; MIGRATE_GATEWAY_HOST=/)
})


test('pull migration releases only its own hold, and only on transfer failure', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'migration-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const migrate = block('migrate_main')
  const instructions = migrate.slice(migrate.indexOf('backup_id=$(migrate_remote'), migrate.indexOf('  if [ "$INSTALL_ENV" = bt ]'))
    .replaceAll('/var/lib/cdnca-control-backup', '"$TEST_ROOT"')
    .replaceAll('"$MIGRATE_STAGE/control-api" native-backup', 'control native-backup')
    .replaceAll('/data/cdnca-native-root/cdnca/current/bin/control-api native-backup', 'control native-backup')
  assert.match(instructions, /native-backup restore/)
  const script = `set -Eeuo pipefail
    old_binary=control; signer=test; recipient=test; MIGRATE_SOURCE=old; MIGRATE_WAIT_NODES=0s
    MIGRATE_STAGE="$TEST_ROOT"; gateway_args=(); id=20261223T010203Z-aaaaaaaa
    fail(){ echo "error: $1" >&2; exit 10; }
    log(){ :; }; warn(){ :; }; msg(){ echo "$2"; }
    migrate_remote(){
      case "$1" in
        *'native-backup create'*)
          if [[ $MODE == wrong-id ]]; then id=invalid; fi
          echo '{"signer_fingerprint":"test","held":true,"backup_id":"'"$id"'"}' ;;
        *'native-backup status'*)
          if [[ $MODE == stale ]]; then id=previous; fi
          echo '{"freeze":{"mode":"hold","id":"'"$id"'"}}' ;;
        *'native-backup unfreeze'*) echo unfreeze >&2 ;;
        'tar '*) echo transfer >&2; [[ $MODE != transfer && $MODE != stale ]] ;;
        *) exit 91 ;;
      esac
    }
    tar(){ :; }
    control(){ echo "$2" >&2; [[ "$2" != "$MODE" ]]; }
    ${instructions}`
  for (const mode of ['transfer', 'stale', 'wrong-id', 'restore', 'verify-migration', 'ok']) {
    const result = spawnSync('bash', ['-c', script], {
      encoding: 'utf8', env: { PATH: process.env.PATH, MODE: mode, TEST_ROOT: join(dir, mode) },
    })
    assert.equal(result.status, mode === 'ok' ? 0 : 10, `${mode}: ${result.stderr}`)
    assert.equal(result.stderr.includes('unfreeze'), mode === 'transfer', `${mode}: ${result.stderr}`)
    assert.equal(result.stderr.includes('transfer\n'), mode !== 'wrong-id', mode)
    assert.equal(result.stderr.includes('restore\n'), ['restore', 'verify-migration', 'ok'].includes(mode), mode)
  }
})
