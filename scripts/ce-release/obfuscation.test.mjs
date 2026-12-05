import assert from 'node:assert/strict'
import childProcess from 'node:child_process'
import { createHash } from 'node:crypto'
import * as fs from 'node:fs'
import * as path from 'node:path'
import { tmpdir } from 'node:os'
import { syncBuiltinESMExports } from 'node:module'
import test from 'node:test'
import { componentFlags, createObfuscatedBuilder, obfuscationOptions, tool } from './obfuscation.mjs'

const hash = (value) => createHash('sha256').update(value).digest('hex')
const image = JSON.parse(fs.readFileSync(new URL('../../agents/edge-agent/packaging/build/contract.json', import.meta.url))).builder.image
const elf = (arch = 'amd64') => {
  const body = Buffer.alloc(128)
  Buffer.from([127, 69, 76, 70, 2, 1, 1]).copy(body)
  body.writeUInt16LE(arch === 'amd64' ? 62 : 183, 18)
  return body
}
function fixture(t) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(tmpdir(), 'ce-obfuscation-test-')))
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  const source = path.join(root, 'source'), work = path.join(root, 'work'), output = path.join(root, 'public')
  const contract = path.join(source, 'agents/edge-agent/packaging/build')
  fs.mkdirSync(contract, { recursive: true }); fs.mkdirSync(work); fs.mkdirSync(output)
  fs.writeFileSync(path.join(contract, 'contract.json'), JSON.stringify({ builder: { image, toolchain: 'go1.27.3' } }))
  const seed = 'AQIDBAUGBwg=', seedFile = path.join(root, 'seed')
  fs.writeFileSync(seedFile, seed, { mode: 0o600 })
  const env = { ...process.env, CE_OBFUSCATE: '1', CE_GARBLE_SEED_FILE: seedFile, CE_GARBLE_MAP_DIR: path.join(root, 'maps') }
  return { root, source, work, output, seed, seedFile, env }
}
function fakeCommands(t, f, fault = '') {
  const calls = []
  t.mock.method(childProcess, 'execFileSync', (command, args) => {
    calls.push({ command, args })
    if (command === 'go') { assert.deepEqual(args, ['env', 'GOMODCACHE']); return '/fixture/module-cache\n' }
    assert.equal(command, 'docker')
    if (args.includes('/garble-install.sh')) {
      const bin = args.find((value) => value.endsWith(':/garble-bin:rw')).slice(0, -':/garble-bin:rw'.length)
      fs.writeFileSync(path.join(bin, 'garble'), 'pinned tool fixture')
    } else {
      if (fault === 'build') { const error = new Error(`failed command -seed=${f.seed}`); error.stderr = `failure ${f.seed}`; throw error }
      const out = args.find((value) => value.endsWith(':/out:rw')).slice(0, -':/out:rw'.length)
      const name = args[args.indexOf('-o') + 1].slice('/out/'.length)
      const arch = args.find((value) => value.startsWith('GOARCH=')).slice('GOARCH='.length)
      fs.writeFileSync(path.join(out, name), fault === 'elf' ? Buffer.alloc(128) : elf(arch))
    }
    return ''
  })
  syncBuiltinESMExports()
  t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports() })
  return calls
}

test('ordinary builds are the default and need no private inputs', () => {
  assert.equal(obfuscationOptions({}), null)
  assert.equal(obfuscationOptions({ CE_OBFUSCATE: '0', CE_GARBLE_SEED_FILE: '/missing' }), null)
  assert.throws(() => obfuscationOptions({ CE_OBFUSCATE: 'true' }), /must be 0 or 1/)
})

test('private inputs reject symlinks, public modes, weak seeds and paths inside either public tree', (t) => {
  const f = fixture(t)
  const options = () => obfuscationOptions(f.env, [f.source, f.output])
  assert.equal(options().seed, f.seed)
  fs.chmodSync(f.seedFile, 0o644); assert.throws(options, /private regular/); fs.chmodSync(f.seedFile, 0o600)
  fs.writeFileSync(f.seedFile, 'bad'); assert.throws(options, /8 bytes/); fs.writeFileSync(f.seedFile, f.seed)
  const link = path.join(f.root, 'link'); fs.symlinkSync(f.seedFile, link)
  assert.throws(() => obfuscationOptions({ ...f.env, CE_GARBLE_SEED_FILE: link }, [f.source, f.output]), /private regular/)
  for (const publicRoot of [f.source, f.output]) {
    const seed = path.join(publicRoot, 'seed'); fs.copyFileSync(f.seedFile, seed); fs.chmodSync(seed, 0o600)
    assert.throws(() => obfuscationOptions({ ...f.env, CE_GARBLE_SEED_FILE: seed }, [f.source, f.output]), /outside/)
    assert.throws(() => obfuscationOptions({ ...f.env, CE_GARBLE_MAP_DIR: path.join(publicRoot, 'maps') }, [f.source, f.output]), /outside/)
  }
  const alias = path.join(f.root, 'source-alias'); fs.symlinkSync(f.source, alias)
  assert.throws(() => obfuscationOptions({ ...f.env, CE_GARBLE_SEED_FILE: path.join(f.source, 'seed') }, [alias]), /outside/)
  fs.mkdirSync(f.env.CE_GARBLE_MAP_DIR)
  assert.throws(options, /already exists/)
})

test('all five components use the pinned isolated toolchain and retain only public digests in signed evidence', (t) => {
  const f = fixture(t), calls = fakeCommands(t, f)
  const builder = createObfuscatedBuilder(f.source, f.work, obfuscationOptions(f.env, [f.source, f.output]))
  const jobs = {
    'control-api': './services/control-api/cmd/control-api', 'agent-gateway': './services/agent-gateway/cmd/agent-gateway',
    'control-upgrade-runner': './services/control-api/cmd/control-upgrade-runner', 'edge-agent': './agents/edge-agent/cmd/edge-agent',
    'cdnca-edge-agent-helper': './agents/edge-agent/packaging/helper/cmd/cdnca-edge-agent-helper',
  }
  for (const [component, target] of Object.entries(jobs)) builder.build(component, target, '-s -w', path.join(f.output, component), 'amd64')
  const summary = builder.summary(), published = JSON.stringify(summary)
  assert.equal(summary.tool, `${tool.module}@${tool.version}`)
  assert.equal(summary.tool_sum, tool.sum)
  assert.equal(summary.tool_sha256, hash('pinned tool fixture'))
  assert.equal(summary.seed_sha256, hash(f.seed))
  assert.equal(published.includes(f.seed), false)
  assert.equal(Object.hasOwn(summary, 'seed'), false)
  assert.deepEqual(Object.keys(summary.components).sort(), Object.keys(jobs).sort())
  const builds = calls.filter(({ args }) => args.includes('/garble-bin/garble'))
  assert.equal(builds.length, 5)
  for (const [index, [name]] of Object.entries(jobs).entries()) {
    const args = builds[index].args
    assert.ok(args.includes(image)); assert.ok(args.includes('GOGARBLE=github.com/cdnca/cdnca'))
    assert.ok(args.includes('-mod=readonly')); assert.ok(args.includes('-trimpath'))
    assert.equal(args.includes('-tiny'), false)
    assert.equal(args.includes('-literals'), componentFlags[name].includes('-literals'))
    assert.equal(args.includes('GOWORK=off'), ['control-upgrade-runner', 'edge-agent', 'cdnca-edge-agent-helper'].includes(name))
    assert.equal(summary.components[name].sha256, hash(elf()))
  }
  builder.finish({ source: { commit: 'a'.repeat(40) } })
  const record = path.join(f.env.CE_GARBLE_MAP_DIR, 'reverse.json')
  assert.equal(fs.statSync(f.env.CE_GARBLE_MAP_DIR).mode & 0o777, 0o700)
  assert.equal(fs.statSync(record).mode & 0o777, 0o600)
  assert.equal(JSON.parse(fs.readFileSync(record)).seed, f.seed)
  assert.equal(fs.readdirSync(f.output).some((file) => /seed|reverse|map/.test(file)), false)
})

for (const fault of ['build', 'elf']) test(`${fault} failures publish no successful evidence and redact the seed`, (t) => {
  const f = fixture(t); fakeCommands(t, f, fault)
  const builder = createObfuscatedBuilder(f.source, f.work, obfuscationOptions(f.env, [f.source, f.output]))
  assert.throws(() => builder.build('control-api', './services/control-api/cmd/control-api', '-s -w', path.join(f.output, 'control-api'), 'amd64'), (error) => {
    assert.equal(error.message.includes(f.seed), false)
    return true
  })
  assert.equal(fs.existsSync(f.env.CE_GARBLE_MAP_DIR), false)
  assert.deepEqual(builder.summary().components, {})
})

test('node provenance rejects a private seed field before writing its public output', (t) => {
  const f = fixture(t), recipe = fs.readFileSync(new URL('../../agents/edge-agent/packaging/build/recipe.sh', import.meta.url), 'utf8')
  const functionBody = recipe.slice(recipe.indexOf('write_provenance() {'), recipe.indexOf('verify_injected_metadata()'))
  const summary = path.join(f.root, 'summary.json'), provenance = path.join(f.output, 'provenance.json')
  const facts = { schema: 'cdnca.ce.obfuscation/v1', tool: `${tool.module}@${tool.version}`, tool_sum: tool.sum,
    tool_sha256: 'b'.repeat(64), builder: image, gogarble: 'github.com/cdnca/cdnca', components: {}, seed_sha256: hash(f.seed) }
  const args = [provenance, 'amd64', 'a'.repeat(64), '128', 'fixture', image, 'c'.repeat(64), '2026-12-06T00:00:00Z',
    '1796515200', 'd'.repeat(40), 'https://example.invalid/source', 'e'.repeat(64), 'f'.repeat(64), 'go1.27.3', '1.0.51', summary]
  fs.writeFileSync(summary, JSON.stringify({ ...facts, seed: f.seed }))
  let result = childProcess.spawnSync('bash', ['-c', `${functionBody}\nwrite_provenance "$@"`, 'bash', ...args], { encoding: 'utf8' })
  assert.notEqual(result.status, 0); assert.equal(fs.existsSync(provenance), false)
  fs.writeFileSync(summary, JSON.stringify(facts))
  result = childProcess.spawnSync('bash', ['-c', `${functionBody}\nwrite_provenance "$@"`, 'bash', ...args], { encoding: 'utf8' })
  assert.equal(result.status, 0, result.stderr)
  assert.deepEqual(JSON.parse(fs.readFileSync(provenance)).obfuscation, facts)
})

for (const obfuscated of [false, true]) test(`a fresh community baseline ${obfuscated ? 'includes public evidence for three obfuscated components in its manifest' : 'builds three ordinary Go components without private configuration'}`, async (t) => {
  const { buildInitialNativeRelease } = await import('../native-initial-release-package.mjs')
  const f = fixture(t), realExec = childProcess.execFileSync
  const git = (args) => realExec('git', ['-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', ...args], { cwd: f.source, encoding: 'utf8' }).trim()
  git(['init', '--quiet', '--initial-branch=main'])
  const files = {
    'go.work': 'go 1.27.3\n', 'scripts/install-node.sh': '#!/usr/bin/env bash\n',
    'agents/edge-agent/packaging/build/contract.json': JSON.stringify({ builder: { image, toolchain: 'go1.27.3' } }),
    'scripts/ce-release/garble-install.sh': '#!/usr/bin/env bash\n',
    'docs/runbooks/platform-admin-recovery.md': '# 主控平台管理员本地恢复\nfixture\n',
    'services/control-api/migrations/001_fixture.up.sql': 'SELECT 1;\n',
    'services/control-api/migrations/001_fixture.down.sql': 'SELECT 2;\n',
    'infra/clickhouse/migrations/001_fixture.up.sql': 'SELECT 1;\n',
    'scripts/native-runtime/configure-clickhouse.py': '# fixture\n',
  }
  for (const [file, content] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(f.source, file)), { recursive: true }); fs.writeFileSync(path.join(f.source, file), content) }
  git(['add', '--', ...Object.keys(files)]); git(['commit', '--quiet', '-m', 'baseline fixture'])
  const commit = git(['rev-parse', 'HEAD']), tree = git(['rev-parse', 'HEAD^{tree}'])
  const calls = []
  t.mock.method(childProcess, 'execFileSync', (command, args, options) => {
    calls.push({ command, args })
    if (command === 'git') {
      const clean = args.filter((value) => value !== '--no-replace-objects')
      if (clean[0] === 'ls-remote') return `${commit}\trefs/heads/main`
      return realExec(command, args, { ...options, cwd: f.source })
    }
    if (command === 'docker') {
      if (args.includes('/garble-install.sh')) {
        const bin = args.find((value) => value.endsWith(':/garble-bin:rw')).slice(0, -':/garble-bin:rw'.length)
        fs.writeFileSync(path.join(bin, 'garble'), 'tool fixture')
      } else {
        const out = args.find((value) => value.endsWith(':/out:rw')).slice(0, -':/out:rw'.length)
        const name = args[args.indexOf('-o') + 1].slice('/out/'.length), body = elf()
        body.writeUInt16LE(2, 16); fs.writeFileSync(path.join(out, name), body)
      }
      return ''
    }
    if (command === 'go' && args[0] === 'env') return '/fixture/modcache'
    if (command === 'go') {
      const file = args[args.indexOf('-o') + 1], body = elf()
      body.writeUInt16LE(2, 16)
      fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, body)
      return ''
    }
    if (command === 'pnpm') {
      if (args.at(-1) === 'build') {
        const dist = path.join(options.cwd, 'apps/web/dist')
        fs.mkdirSync(dist, { recursive: true })
        fs.writeFileSync(path.join(dist, 'index.html'), '<script src="/runtime-config.js"></script>')
        fs.writeFileSync(path.join(dist, 'runtime-config.js'), '// public fixture\n')
      }
      return ''
    }
    return realExec(command, args, options)
  })
  syncBuiltinESMExports()
  t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports() })
  const result = buildInitialNativeRelease({ commit, remoteRef: 'refs/heads/main', baseline: true, version: '1.0.51', arch: 'amd64',
    allowEmptySiteKey: true, outputDir: path.join(f.output, 'baseline'), env: obfuscated ? f.env : { CE_OBFUSCATE: '0' } })
  assert.equal(result.source.commit, commit); assert.equal(result.source.tree, tree)
  assert.equal(calls.filter(({ command }) => command === 'go').length, obfuscated ? 1 : 3)
  assert.equal(calls.filter(({ command }) => command === 'docker').length, obfuscated ? 4 : 0)
  const manifest = JSON.parse(fs.readFileSync(path.join(f.output, 'baseline/release.manifest.json')))
  const evidence = manifest.files.find(({ path }) => path === 'evidence/obfuscation.json')
  assert.equal(Boolean(evidence), obfuscated)
  if (obfuscated) {
    const archive = fs.readFileSync(path.join(f.output, 'baseline/native-management.tar'))
    assert.equal(archive.includes(Buffer.from(f.seed)), false)
    const published = JSON.parse(fs.readFileSync(path.join(f.env.CE_GARBLE_MAP_DIR, 'reverse.json')))
    assert.equal(Object.keys(published.components).length, 3)
    assert.ok(published.components['control-upgrade-runner'].sha256)
  }
  assert.equal(fs.existsSync(f.env.CE_GARBLE_MAP_DIR), obfuscated)
})

for (const tamper of [false, true]) test(`edge wrapper and real recipe ${tamper ? 'reject changed helper bytes' : 'bind agent/helper provenance and export the identical helper'}`, (t) => {
  const f = fixture(t)
  const contract = JSON.parse(fs.readFileSync(new URL('../../agents/edge-agent/packaging/build/contract.json', import.meta.url)))
  for (const root of contract.source_roots) fs.mkdirSync(path.join(f.source, root), { recursive: true })
  for (const file of ['scripts/edge-agent-release-build.sh', 'scripts/ce-release/obfuscation.mjs', 'scripts/ce-release/garble-install.sh',
    'agents/edge-agent/packaging/build/contract.json', 'agents/edge-agent/packaging/build/recipe.sh']) {
    fs.mkdirSync(path.dirname(path.join(f.source, file)), { recursive: true })
    fs.copyFileSync(new URL(`../../${file}`, import.meta.url), path.join(f.source, file))
  }
  for (const name of ['lib', 'install', 'preflight', 'rollback', 'uninstall', 'upgrade']) {
    const file = path.join(f.source, 'agents/edge-agent/packaging/scripts', `${name}.sh`)
    fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, '#!/usr/bin/env bash\n')
  }
  const bin = path.join(f.root, 'bin'); fs.mkdirSync(bin)
  fs.writeFileSync(path.join(bin, 'go'), `#!/usr/bin/env node
if (process.argv[2] === 'env') process.stdout.write('/fixture/modcache\\n')
else if (process.argv[2] === 'version' && process.argv[3] !== '-m') process.stdout.write('go version go1.27.3 linux/amd64\\n')
`, { mode: 0o755 })
  fs.writeFileSync(path.join(bin, 'docker'), `#!/usr/bin/env node
const fs = require('node:fs'), path = require('node:path'), cp = require('node:child_process')
const args = process.argv.slice(2)
const mount = (target) => args.find((arg) => arg.endsWith(':' + target)).slice(0, -target.length - 1)
if (args.includes('/garble-install.sh')) fs.writeFileSync(path.join(mount('/garble-bin:rw'), 'garble'), 'pinned tool fixture')
else if (args.includes('/garble-bin/garble')) {
  const name = args[args.indexOf('-o') + 1].slice('/out/'.length), data = Buffer.alloc(512)
  Buffer.from([127, 69, 76, 70, 2, 1, 1]).copy(data)
  data.writeUInt16LE(args.includes('GOARCH=amd64') ? 62 : 183, 18)
  data.write(args.find((arg) => arg.startsWith('-ldflags=')).slice(9), 64)
  fs.writeFileSync(path.join(mount('/out:rw'), name), data)
} else {
  const staged = mount('/ce-obfuscated:ro'), source = mount('/workspace:ro'), input = mount('/input:ro'), output = mount('/output:rw')
  if (${tamper}) fs.appendFileSync(path.join(staged, 'cdnca-edge-agent-helper'), 'changed')
  const original = path.join(source, 'agents/edge-agent/packaging/build/recipe.sh'), adapted = path.join(input, 'recipe-test.sh')
  fs.writeFileSync(adapted, fs.readFileSync(original, 'utf8').replaceAll('/ce-obfuscated', staged))
  const convert = (arg) => arg.replace(/^\\/workspace(?=\\/|$)/, source).replace(/^\\/input(?=\\/|$)/, input).replace(/^\\/output(?=\\/|$)/, output)
  const result = cp.spawnSync('bash', [adapted, ...args.slice(args.indexOf('/workspace/agents/edge-agent/packaging/build/recipe.sh') + 1).map(convert)],
    { stdio: 'inherit', env: { ...process.env, EDGE_RELEASE_CE_OBFUSCATED: '1' } })
  process.exit(result.status ?? 91)
}
`, { mode: 0o755 })
  const arch = process.arch === 'arm64' ? 'amd64' : 'arm64', output = path.join(f.output, 'release'), helper = path.join(f.output, 'helper')
  const result = childProcess.spawnSync('bash', [path.join(f.source, 'scripts/edge-agent-release-build.sh'), '--output-dir', output, '--arch', arch,
    '--version', '1.0.51', '--build-id', 'fixture-build', '--source-repository', 'https://example.invalid/source',
    '--source-commit', 'a'.repeat(40), '--source-date-epoch', '1796515200'], { encoding: 'utf8', timeout: 20000,
    env: { ...f.env, PATH: `${bin}:${process.env.PATH}`, CE_EDGE_HELPER_OUTPUT: helper } })
  if (tamper) {
    assert.notEqual(result.status, 0); assert.match(result.stderr, /CE staged hashes differ/)
    assert.equal(fs.existsSync(output), false); assert.equal(fs.existsSync(helper), false)
  } else {
    assert.equal(result.status, 0, result.stderr)
    const provenance = JSON.parse(fs.readFileSync(path.join(output, 'edge-agent.provenance.json')))
    assert.equal(provenance.obfuscation.components['edge-agent'].sha256, hash(fs.readFileSync(path.join(output, 'edge-agent'))))
    assert.equal(provenance.obfuscation.components['cdnca-edge-agent-helper'].sha256, hash(fs.readFileSync(helper)))
    assert.ok(fs.readFileSync(path.join(output, 'edge-agent.spdx.json'), 'utf8').includes(hash(fs.readFileSync(helper))))
    assert.equal(JSON.stringify(provenance).includes(f.seed), false)
    assert.equal(Object.hasOwn(provenance.obfuscation, 'seed'), false)
  }
})

for (const changed of [false, true]) test(`cached packages ${changed ? 'are invalidated when the seed or build mode changes' : 'remain reusable with the same source and build identity'}`, (t) => {
  const f = fixture(t), script = fs.readFileSync(new URL('./build.sh', import.meta.url), 'utf8')
  const start = script.indexOf('if [ -s "$OUT/BUILD" ] && {'), end = script.indexOf('\nfi', start) + 3
  assert.ok(start > 0 && end > start)
  fs.writeFileSync(path.join(f.output, 'BUILD'), 'commit=fixture\nobfuscation=old-identity\n')
  for (const name of ['edge', 'node', 'install', 'runtime-build']) fs.mkdirSync(path.join(f.output, name))
  const result = childProcess.spawnSync('bash', ['-c', script.slice(start, end)], { encoding: 'utf8',
    env: { ...process.env, OUT: f.output, COMMIT: 'fixture', OBFUSCATION_ID: changed ? 'new-identity' : 'old-identity' } })
  assert.equal(result.status, 0, result.stderr)
  for (const name of ['edge', 'node', 'install']) assert.equal(fs.existsSync(path.join(f.output, name)), !changed)
  assert.equal(fs.existsSync(path.join(f.output, 'runtime-build')), true)
})

test('runner verification reads only exact manifest-covered evidence, from payload or archive', async (t) => {
  const { nativeReleaseObfuscation } = await import('../native-control-install-package.mjs')
  const f = fixture(t), content = JSON.stringify({ schema: 'cdnca.ce.obfuscation/v1', fixture: true }) + '\n'
  const entry = { path: 'evidence/obfuscation.json', sha256: hash(content), bytes: Buffer.byteLength(content), mode: 0o644 }
  const evidence = path.join(f.output, entry.path)
  fs.mkdirSync(path.dirname(evidence)); fs.writeFileSync(evidence, content, { mode: 0o644 })
  assert.deepEqual(nativeReleaseObfuscation(f.output, { files: [] }), undefined)
  assert.deepEqual(nativeReleaseObfuscation(f.output, { files: [entry] }), JSON.parse(content))
  childProcess.execFileSync('tar', ['-cf', path.join(f.output, 'native-management.tar'), '-C', f.output, entry.path])
  fs.unlinkSync(evidence)
  assert.deepEqual(nativeReleaseObfuscation(f.output, { files: [entry] }), JSON.parse(content))
  assert.throws(() => nativeReleaseObfuscation(f.output, { files: [{ ...entry, sha256: '0'.repeat(64) }] }), /signed manifest/)
  assert.throws(() => nativeReleaseObfuscation(f.output, { files: [{ ...entry, bytes: entry.bytes + 1 }] }), /signed manifest/)
  fs.writeFileSync(evidence, 'changed')
  assert.throws(() => nativeReleaseObfuscation(f.output, { files: [entry] }), /signed manifest/)
})

function runnerEvidence(f) {
  return { schema: 'cdnca.ce.obfuscation/v1', tool: `${tool.module}@${tool.version}`, tool_sum: tool.sum,
    tool_sha256: hash('pinned tool fixture'), builder: image, gogarble: 'github.com/cdnca/cdnca', seed_sha256: hash(f.seed),
    components: { 'control-upgrade-runner': { flags: ['-literals'], package: './services/control-api/cmd/control-upgrade-runner',
      ldflags: '-s -w', arch: 'amd64', sha256: hash(elf()) } } }
}

test('native runner verification rebuilds the obfuscated runner and compares exact signed bytes', async (t) => {
  const { buildNativeUpgradeRunner } = await import('../native-control-install-package.mjs')
  const f = fixture(t), calls = fakeCommands(t, f), evidence = runnerEvidence(f)
  fs.mkdirSync(f.env.CE_GARBLE_MAP_DIR)
  const rebuilt = buildNativeUpgradeRunner(f.source, path.join(f.output, 'runner.verify'), 'amd64', evidence, f.env)
  assert.equal(rebuilt.sha256, evidence.components['control-upgrade-runner'].sha256)
  assert.equal(calls.filter(({ command }) => command === 'docker').length, 2)
  assert.equal(calls.some(({ args }) => args[0] === 'build'), false)
  assert.deepEqual(fs.readdirSync(f.env.CE_GARBLE_MAP_DIR), [])
})

for (const fault of ['seed', 'tool', 'binary', 'flags', 'disabled']) test(`native runner reproduction rejects ${fault} drift`, async (t) => {
  const { buildNativeUpgradeRunner } = await import('../native-control-install-package.mjs')
  const f = fixture(t), calls = fakeCommands(t, f), evidence = runnerEvidence(f), env = { ...f.env }
  if (fault === 'seed') evidence.seed_sha256 = '0'.repeat(64)
  if (fault === 'tool') evidence.tool_sha256 = '0'.repeat(64)
  if (fault === 'binary') evidence.components['control-upgrade-runner'].sha256 = '0'.repeat(64)
  if (fault === 'flags') evidence.components['control-upgrade-runner'].flags = []
  if (fault === 'disabled') env.CE_OBFUSCATE = '0'
  assert.throws(() => buildNativeUpgradeRunner(f.source, path.join(f.output, 'runner.verify'), 'amd64', evidence, env), /CE|evidence/)
  if (['seed', 'flags', 'disabled'].includes(fault)) assert.equal(calls.length, 0)
})

test('native runner verification without evidence keeps the ordinary Go reproduction path', async (t) => {
  const { buildNativeUpgradeRunner } = await import('../native-control-install-package.mjs')
  const f = fixture(t), calls = []
  t.mock.method(childProcess, 'execFileSync', (command, args, options) => {
    calls.push(command); assert.equal(command, 'go')
    assert.ok(args.includes('-mod=readonly')); assert.ok(args.includes('-ldflags=-s -w'))
    assert.equal(options.env.GOWORK, 'off'); assert.equal(options.env.GOOS, 'linux')
    fs.writeFileSync(args[args.indexOf('-o') + 1], elf())
    return ''
  })
  syncBuiltinESMExports(); t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports() })
  assert.equal(buildNativeUpgradeRunner(f.source, path.join(f.output, 'runner.verify'), 'amd64').sha256, hash(elf()))
  assert.deepEqual(calls, ['go'])
})
