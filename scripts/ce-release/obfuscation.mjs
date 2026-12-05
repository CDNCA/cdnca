import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import * as fs from 'node:fs'
import * as path from 'node:path'
import { tmpdir } from 'node:os'
import { isDeepStrictEqual } from 'node:util'
import { pathToFileURL } from 'node:url'

export const tool = { module: 'mvdan.cc/garble', version: 'v0.18.0', sum: 'h1:PWKaJuaU7pN8Wdb8R++L324hjRCYb53HWRAj+/g8aJY=' }
export const componentFlags = {
  'control-api': [], 'agent-gateway': [], 'control-upgrade-runner': ['-literals'],
  'edge-agent': ['-literals'], 'cdnca-edge-agent-helper': [],
}
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex')
const inside = (parent, child) => child === parent || child.startsWith(parent + path.sep)

export function obfuscationOptions(env, protectedPaths = []) {
  if (env.CE_OBFUSCATE === undefined || env.CE_OBFUSCATE === '0') return null
  if (env.CE_OBFUSCATE !== '1') throw new Error('CE_OBFUSCATE must be 0 or 1')
  const seedFile = env.CE_GARBLE_SEED_FILE, mapDir = env.CE_GARBLE_MAP_DIR
  if (!path.isAbsolute(seedFile ?? '') || !path.isAbsolute(mapDir ?? '')) throw new Error('CE obfuscation needs absolute external seed and map paths')
  const stat = fs.lstatSync(seedFile)
  if (!stat.isFile() || stat.nlink !== 1 || (stat.mode & 0o077) !== 0) throw new Error('CE seed must be a private regular file')
  const seedPath = fs.realpathSync(seedFile), maps = path.join(fs.realpathSync(path.dirname(mapDir)), path.basename(mapDir))
  for (const protectedPath of protectedPaths.map((item) => fs.existsSync(item) ? fs.realpathSync(item) : path.resolve(item))) {
    if (inside(protectedPath, seedPath) || inside(protectedPath, maps)) throw new Error('CE private inputs must stay outside source and release trees')
  }
  if (fs.lstatSync(maps, { throwIfNoEntry: false })) throw new Error('CE map directory already exists')
  const seed = fs.readFileSync(seedPath, 'utf8').trim()
  if (!/^[A-Za-z0-9+/]{11}=?$/.test(seed) || Buffer.from(seed, 'base64').length !== 8 ||
      Buffer.from(seed, 'base64').toString('base64').replace(/=+$/, '') !== seed.replace(/=+$/, '')) throw new Error('CE seed must encode exactly 8 bytes')
  return { seed, mapDir: maps, proxy: env.CE_GARBLE_INSTALL_PROXY ?? '', env }
}

// Same pinned builder and module checksum as the ordinary release toolchain.
// No -tiny: panic diagnostics remain available for private reverse lookup.
export function createObfuscatedBuilder(source, work, options) {
  const contract = JSON.parse(fs.readFileSync(path.join(source, 'agents/edge-agent/packaging/build/contract.json'), 'utf8'))
  const image = contract.builder.image
  if (!/^docker\.io\/library\/golang:1\.27\.3-bookworm@sha256:[0-9a-f]{64}$/.test(image) || contract.builder.toolchain !== 'go1.27.3') throw new Error('CE builder must pin Go 1.27.3 by digest')
  const run = (command, args) => {
    try { return execFileSync(command, args, { cwd: source, env: options.env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 16 << 20 }).trim() }
    catch (error) { throw new Error(`CE isolated build failed: ${String(error.stderr ?? '').replaceAll(options.seed, '[redacted]').slice(-4000)}`) }
  }
  const bin = path.join(work, 'ce-tool'), out = path.join(work, 'ce-binaries')
  fs.mkdirSync(bin); fs.mkdirSync(out)
  const cache = run('go', ['env', 'GOMODCACHE'])
  const common = ['run', '--rm', '--user', `${process.getuid()}:${process.getgid()}`, '--tmpfs', '/tmp:rw,exec,nosuid,size=6g',
    '-e', 'HOME=/tmp/home', '-e', 'GOCACHE=/tmp/go-cache', '-e', 'GARBLE_CACHE=/tmp/garble-cache',
    '-e', 'GOMODCACHE=/modcache', '-e', 'GOTOOLCHAIN=local', '-v', `${cache}:/modcache:ro`]
  run('docker', [...common, '-e', 'GOPROXY=off', '-e', `GARBLE_INSTALL_PROXY=${options.proxy || 'file:///modcache/cache/download'}`,
    '-v', `${path.join(source, 'scripts/ce-release/garble-install.sh')}:/garble-install.sh:ro`, '-v', `${bin}:/garble-bin:rw`,
    image, 'bash', '/garble-install.sh', '/garble-bin'])
  const record = { schema: 'cdnca.ce.obfuscation/v1', tool: `${tool.module}@${tool.version}`, tool_sum: tool.sum,
    tool_sha256: sha256(fs.readFileSync(path.join(bin, 'garble'))), builder: image, gogarble: 'github.com/cdnca/cdnca', components: {} }
  return {
    build(component, target, ldflags, filename, arch) {
      if (!Object.hasOwn(componentFlags, component) || !['amd64', 'arm64'].includes(arch)) throw new Error('invalid CE build component or architecture')
      const runner = component === 'control-upgrade-runner', edge = component === 'edge-agent' || component === 'cdnca-edge-agent-helper'
      const directory = runner ? '/src/services/control-api' : edge ? '/src/agents/edge-agent' : '/src'
      const goTarget = runner ? './cmd/control-upgrade-runner' : edge ? target.replace('./agents/edge-agent/', './') : target
      const args = ['build', '-trimpath', '-buildvcs=false', '-mod=readonly', `-ldflags=${ldflags}`, '-o', `/out/${component}`, goTarget]
      run('docker', [...common, '-e', 'GOPROXY=off', '-e', 'GOENV=off', '-e', 'CGO_ENABLED=0', '-e', 'GOOS=linux',
        '-e', `GOARCH=${arch}`, '-e', 'GOAMD64=v1', '-e', `GOWORK=${runner || edge ? 'off' : '/src/go.work'}`,
        '-e', `GOGARBLE=${record.gogarble}`, '-v', `${source}:/src:ro`, '-v', `${bin}:/garble-bin:ro`, '-v', `${out}:/out:rw`,
        '-w', directory, image, '/garble-bin/garble', ...componentFlags[component], `-seed=${options.seed}`, ...args])
      fs.mkdirSync(path.dirname(filename), { recursive: true })
      fs.renameSync(path.join(out, component), filename)
      const binary = fs.readFileSync(filename)
      if (binary.length < 64 || !binary.subarray(0, 7).equals(Buffer.from([127, 69, 76, 70, 2, 1, 1])) ||
          binary.readUInt16LE(18) !== (arch === 'amd64' ? 62 : 183)) throw new Error('CE output is not the expected Linux ELF')
      fs.chmodSync(filename, 0o755)
      record.components[component] = { flags: componentFlags[component], package: target, ldflags, arch, sha256: sha256(binary) }
    },
    summary() { return { ...record, seed_sha256: sha256(options.seed) } },
    finish(extra) {
      fs.mkdirSync(options.mapDir, { mode: 0o700 })
      fs.writeFileSync(path.join(options.mapDir, 'reverse.json'), JSON.stringify({ ...record, ...extra, seed: options.seed }, null, 2) + '\n', { flag: 'wx', mode: 0o600 })
    },
  }
}

// Reproduce the independent runner; a signed digest never replaces this build.
export function reproduceObfuscatedRunner(source, destination, arch, evidence, env = process.env) {
  const component = evidence?.components?.['control-upgrade-runner']
  if (evidence?.schema !== 'cdnca.ce.obfuscation/v1' || evidence.tool !== `${tool.module}@${tool.version}` ||
      evidence.tool_sum !== tool.sum || evidence.gogarble !== 'github.com/cdnca/cdnca' ||
      !/^[a-f0-9]{64}$/.test(evidence.tool_sha256 ?? '') || !/^[a-f0-9]{64}$/.test(evidence.seed_sha256 ?? '') ||
      component?.arch !== arch || component.package !== './services/control-api/cmd/control-upgrade-runner' ||
      component.ldflags !== '-s -w' || !isDeepStrictEqual(component.flags, componentFlags['control-upgrade-runner']) ||
      !/^[a-f0-9]{64}$/.test(component.sha256 ?? '')) throw new Error('invalid CE runner build evidence')
  if (env.CE_OBFUSCATE !== '1') throw new Error('CE runner reproduction needs CE_OBFUSCATE=1 and its private seed')
  const work = fs.realpathSync(fs.mkdtempSync(path.join(tmpdir(), 'cdnca-ce-runner-verify-')))
  try {
    const options = obfuscationOptions({ ...env, CE_GARBLE_MAP_DIR: path.join(work, 'unused-private-record') }, [source])
    if (sha256(options.seed) !== evidence.seed_sha256) throw new Error('CE runner seed differs from signed evidence')
    const builder = createObfuscatedBuilder(source, work, options)
    const current = builder.summary()
    if (current.tool_sha256 !== evidence.tool_sha256 || current.builder !== evidence.builder) throw new Error('CE runner toolchain differs from signed evidence')
    builder.build('control-upgrade-runner', component.package, component.ldflags, destination, arch)
    if (builder.summary().components['control-upgrade-runner'].sha256 !== component.sha256) throw new Error('CE reproduced runner differs from signed evidence')
  } finally { fs.rmSync(work, { recursive: true, force: true }) }
}

// Wrapper-only staging. recipe.sh validates these bytes before signing provenance.
export function prepareEdgeObfuscation(source, work, output, arch, version, buildID, commit, epoch, env = process.env) {
  if (!/^[a-zA-Z0-9._-]{1,128}$/.test(buildID) || !/^[0-9a-f]{40}$/.test(commit) ||
      !/^[1-9][0-9]*$/.test(epoch) || !/^[0-9]+\.[0-9]+\.[0-9]+$/.test(version)) throw new Error('invalid CE edge build metadata')
  const options = obfuscationOptions(env, [source, path.dirname(output)])
  if (!options) throw new Error('edge staging needs CE_OBFUSCATE=1')
  const builder = createObfuscatedBuilder(source, work, options)
  const directory = path.join(work, 'ce-edge')
  fs.mkdirSync(directory)
  builder.build('edge-agent', './agents/edge-agent/cmd/edge-agent', `-buildid= -s -w -X main.agentVersion=${version} -X main.buildID=${buildID}`, path.join(directory, 'edge-agent'), arch)
  builder.build('cdnca-edge-agent-helper', './agents/edge-agent/packaging/helper/cmd/cdnca-edge-agent-helper', '-s -w -buildid=', path.join(directory, 'cdnca-edge-agent-helper'), arch)
  fs.writeFileSync(path.join(directory, 'summary.json'), JSON.stringify(builder.summary()) + '\n', { flag: 'wx', mode: 0o644 })
  builder.finish({ source: { commit }, version, arch, source_date_epoch: epoch })
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const [command, ...args] = process.argv.slice(2)
  try {
    if (command === 'identity' && args.length === 2) {
      const options = obfuscationOptions(process.env, args)
      process.stdout.write(options ? `${tool.module}@${tool.version}:${sha256(options.seed)}\n` : 'plain-go\n')
    } else if (command === 'edge' && args.length === 8) prepareEdgeObfuscation(...args)
    else throw new Error('invalid CE obfuscation command')
  } catch (error) { process.stderr.write(`${error.message}\n`); process.exitCode = 1 }
}
