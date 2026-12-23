import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import test from 'node:test'

const source = readFileSync(new URL('../scripts/install-control.sh', import.meta.url), 'utf8')
function block(name) {
  const value = source.match(new RegExp(`^${name}\\(\\) \\{[\\s\\S]*?^\\}`, 'm'))?.[0]
  assert.ok(value, `missing ${name}`)
  return value
}

test('upgrade verifies the package with the installed release keys before running anything from it', () => {
  const upgrade = block('upgrade_main')
  const verify = upgrade.indexOf('verify_native_install_package "$run/cdnca-control-native.tar" "$LOCAL_UPGRADE_TRUST"')
  assert.ok(verify > 0, 'package must be verified with /var/lib/cdnca-upgrade/artifact-trust.json')
  assert.match(source, /^readonly LOCAL_UPGRADE_TRUST=\/var\/lib\/cdnca-upgrade\/artifact-trust\.json$/m)
  assert.ok(upgrade.indexOf('systemctl stop "$LOCAL_UPGRADE_RUNNER_UNIT"') > verify)
  assert.ok(upgrade.indexOf('local-upgrade --archive "$run/native-support/native-management.tar"') > verify)
})

test('upgrade runs the verified runner in a transient unit that restarts the resident runner', () => {
  const upgrade = block('upgrade_main')
  assert.match(upgrade, /systemd-run --quiet --wait --collect --unit="\$LOCAL_UPGRADE_UNIT" "\$\{properties\[@\]\}" -- \\\n    "\$run\/native-support\/control-upgrade-runner" local-upgrade/)
  assert.match(upgrade, /--property=EnvironmentFile="\$LOCAL_UPGRADE_ENV"/)
  assert.match(upgrade, /ExecStopPost="\/bin\/systemctl --no-block start \$LOCAL_UPGRADE_RUNNER_UNIT"/)
  assert.match(source, /^readonly LOCAL_UPGRADE_ENV=\/etc\/cdnca-upgrade\/native-control-upgrade-runner\.env$/m)
  // The verified package lives outside the shell's temporary directory, so an
  // SSH drop cannot delete it under the running upgrade.
  assert.match(source, /^readonly LOCAL_UPGRADE_WORK=\/var\/lib\/cdnca-control-upgrade$/m)
  assert.doesNotMatch(upgrade, /TEMP_DIR/)
})

test('upgrade refuses a host without an installation and reports an installed release', () => {
  const upgrade = block('upgrade_main')
  assert.ok(upgrade.indexOf('[ -f "$LOCAL_UPGRADE_ENV" ] && [ -L "$NATIVE_ROOT/current" ]') < upgrade.indexOf('acquire_control_install_lock'))
  assert.match(upgrade, /if \[ "\$commit" = "\$current_commit" \]; then/)
})

test('upgrade adds the node package source only when the installation has none', async (t) => {
  const { execFileSync } = await import('node:child_process')
  const { tmpdir } = await import('node:os')
  const { join } = await import('node:path')
  const functions = [source.match(/^check_env_value\(\) \{.*\}$/m)[0], block('upgrade_node_downloads_source')].join('\n')
  const directory = mkdtempSync(join(tmpdir(), 'lu-env-'))
  t.after(() => rmSync(directory, { recursive: true, force: true }))
  const run = (content, server) => {
    const env = join(directory, 'control.env')
    writeFileSync(env, content)
    const result = execFileSync('bash', ['-c', `${functions}\nupgrade_node_downloads_source "$1" "$2"`, 'test', env, server]).toString().trim()
    return { result, env: readFileSync(env, 'utf8') }
  }
  const server = 'https://www.cdnca.com/downloads/ce'
  // Installation from an earlier community installer: no source line, empty license URL.
  assert.deepEqual(run('LICENSE_SERVICE_URL=\nOTHER=1\n', server + '/'), { result: 'added', env: `LICENSE_SERVICE_URL=\nOTHER=1\nCONTROL_NODE_DOWNLOADS_SOURCE=${server}\n` })
  // An empty source line is filled in place.
  assert.deepEqual(run('CONTROL_NODE_DOWNLOADS_SOURCE=\nLICENSE_SERVICE_URL=\n', server), { result: 'added', env: `CONTROL_NODE_DOWNLOADS_SOURCE=${server}\nLICENSE_SERVICE_URL=\n` })
  // Existing values are kept: an explicit source, or a commercial license server.
  assert.deepEqual(run('CONTROL_NODE_DOWNLOADS_SOURCE=https://mirror.example.com/ce\n', server), { result: 'kept', env: 'CONTROL_NODE_DOWNLOADS_SOURCE=https://mirror.example.com/ce\n' })
  assert.deepEqual(run('LICENSE_SERVICE_URL=https://auth.example.com\n', server), { result: 'kept', env: 'LICENSE_SERVICE_URL=https://auth.example.com\n' })
  // No usable https release server: nothing is written.
  for (const bad of ['', 'http://www.cdnca.com/downloads/ce', 'https://x.example.com/a|b']) {
    assert.deepEqual(run('LICENSE_SERVICE_URL=\n', bad), { result: 'unknown', env: 'LICENSE_SERVICE_URL=\n' })
  }
})

test('upgrade applies an added node package source with a control-api restart', () => {
  const upgrade = block('upgrade_main')
  assert.match(upgrade, /node_source=\$\(upgrade_node_downloads_source "\$LOCAL_UPGRADE_CONTROL_ENV" "\$release_server"\)/)
  assert.ok(upgrade.indexOf('node_source=$(upgrade_node_downloads_source') < upgrade.indexOf('if [ "$commit" = "$current_commit" ]; then'))
  assert.match(upgrade, /\[ "\$node_source" != added \] \|\| systemctl restart cdnca-control-api\.service/)
  assert.match(upgrade, /if \[ "\$node_source" = added \] && \[ "\$\(systemctl show --property=MainPID --value cdnca-control-api\.service\)" = "\$control_pid" \]; then/)
})
