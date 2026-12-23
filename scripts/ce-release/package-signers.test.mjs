import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash, generateKeyPairSync } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { renderCEInstaller } from './package-signers.mjs'

const root = resolve(import.meta.dirname, '../..')
const key = generateKeyPairSync('ed25519').publicKey
const release = { key_id: 'self-release', public_key_pem: key.export({ type: 'spki', format: 'pem' }) }
const content = { key_id: 'content', public_key_pem: generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }) }
const pin = createHash('sha256').update('self-release\n').update(key.export({ type: 'spki', format: 'der' })).digest('hex')

for (const [scenario, keys] of [['valid', [content, release]], ['missing', [content]], ['aliased', [release, { ...release, key_id: 'bootstrap' }]]]) {
  test(`CE distribution binds only its own program signing key: ${scenario}`, t => {
    const dir = mkdtempSync(join(tmpdir(), 'ce-signers-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    mkdirSync(join(dir, 'edge-agent')); mkdirSync(join(dir, 'control-native'))
    const pem = join(dir, 'release.pem'), trust = join(dir, 'edge-agent/artifacts.json'), offline = join(dir, 'edge-agent/package-signers.json')
    writeFileSync(pem, release.public_key_pem)
    const mixed = JSON.stringify({ version: 1, keys })
    writeFileSync(trust, mixed)
    const result = spawnSync(process.execPath, [join(import.meta.dirname, 'package-signers.mjs'), root, dir, release.key_id, pem], { encoding: 'utf8' })
    assert.equal(readFileSync(trust, 'utf8'), mixed)
    if (scenario !== 'valid') {
      assert.equal(result.status, 1, result.stderr)
      assert.equal(existsSync(offline), false)
      return
    }
    assert.equal(result.status, 0, result.stderr)
    assert.deepEqual(readFileSync(offline), readFileSync(join(dir, 'control-native/artifacts.json')))
    assert.deepEqual(JSON.parse(readFileSync(offline)), { version: 1, keys: [release] })
    for (const role of ['node', 'control']) {
      const installer = join(dir, `install-${role}.sh`)
      assert.deepEqual(readFileSync(installer, 'utf8').match(/^readonly CDNCA_CE_PACKAGE_SIGNER_SHA256=.*$/gm),
        [`readonly CDNCA_CE_PACKAGE_SIGNER_SHA256="${pin}"`])
      assert.throws(() => renderCEInstaller(installer, release.key_id, pem), /placeholder/)
    }
  })
}

for (const role of ['node', 'control']) test(`raw ${role} installer never trusts a downloaded key by default`, t => {
  const dir = mkdtempSync(join(tmpdir(), 'ce-unrendered-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const installer = readFileSync(join(root, `scripts/install-${role}.sh`), 'utf8')
  const block = installer.match(role === 'node' ? /^install_trust_material\(\) \{[\s\S]*?^\}/m : /^download_native_support\(\) \{[\s\S]*?^\}/m)[0]
  const run = () => spawnSync('bash', ['-c', `set -eu
${installer.match(/^readonly CDNCA_CE_PACKAGE_SIGNER_SHA256=.*$/m)[0]}
TEMP_DIR=$1 TRUST_DIR=$1 ARTIFACT_TRUST_FILE=$1/artifacts.json CONTROL_NATIVE_FILE=''
log() { :; }
fail() { exit 53; }
download_json_verified() { exit 54; }
${block}
${role === 'node' ? 'install_trust_material' : 'download_native_support'}`, 'fixture', dir],
  { encoding: 'utf8', env: { ...process.env, CDNCA_CE_PACKAGE_SIGNER_SHA256: pin } })
  assert.equal(run().status, 53)
  if (role === 'node') {
    writeFileSync(join(dir, 'artifacts.json'), JSON.stringify({ version: 1, keys: [content] }))
    assert.equal(run().status, 53, 'a cached content key is not an explicit local program key')
  }
})
