import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { spawnSync } from './helpers/large-bash-script.mjs'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { createServer as createNetServer } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'

// Root entry regression, two groups: the container image (apps/web/nginx.conf,
// no website bundle, so / always redirects to the console) and the native
// install (scripts/install-control.sh write_nginx_config: a theme bundle or
// the built-in website answers /, only without either does / redirect).
// The redirect keeps the query string and must not shadow the API, health
// or download locations. Installed native hosts get the same block from
// converge-management-web-nginx.py (covered by its Python tests); here the
// rendered configurations run under a real nginx when one is available.
const containerConfig = readFileSync(new URL('../apps/web/nginx.conf', import.meta.url), 'utf8')
const installer = readFileSync(new URL('../scripts/install-control.sh', import.meta.url), 'utf8')

test('container root redirects to the console keeping the query string', () => {
  assert.ok(containerConfig.includes('        location = / {\n' +
    '            absolute_redirect off;\n' +
    '            return 302 /dashboard/$is_args$args;\n' +
    '        }\n'))
  // The image ships no site entry for / to fall back to.
  assert.doesNotMatch(containerConfig, /\/site\/|site-themes/)
  for (const location of ['location ^~ /v1/ {', 'location = /healthz {', 'location ^~ /downloads/ {']) {
    assert.ok(containerConfig.includes(location), location)
  }
})

test('native root serves the site entry and only redirects without one', () => {
  assert.ok(installer.includes('        location = / {\n' +
    '            if (-f ${DATA_DIR}/site-themes/current.html) { rewrite ^ /site/t/current.html last; }\n' +
    '            try_files /site/index.html @console_entry;\n' +
    '        }\n' +
    '        location @console_entry {\n' +
    '            absolute_redirect off;\n' +
    '            return 302 /dashboard/\\$is_args\\$args;\n' +
    '        }\n'))
  for (const location of ['location ^~ /v1/ {', 'location = /healthz {', 'location = /health/live {',
    'location = /health/ready {', 'location ^~ /downloads/ {']) {
    assert.ok(installer.includes(location), location)
  }
})

// Fixture files must be readable by the nginx worker user, whatever the
// test process's umask is.
process.umask(0o022)
const nginxBin = process.env.NGINX_BIN ||
  spawnSync('sh', ['-c', 'command -v nginx'], { encoding: 'utf8' }).stdout.trim()
const nginxSkip = nginxBin && existsSync(nginxBin) ? false : 'nginx binary not available (set NGINX_BIN)'

function freePort() {
  return new Promise((resolve, reject) => {
    const server = createNetServer()
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address()
      server.close(() => resolve(port))
    })
  })
}

async function upstream(t) {
  const server = createServer((request, response) => {
    response.writeHead(200, { 'content-type': 'text/plain' })
    response.end(`upstream:${request.url}\n`)
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  t.after(() => server.close())
  return server.address().port
}

function write(path, body) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, body)
}

async function startNginx(t, directory, config) {
  const configPath = join(directory, 'nginx.conf')
  writeFileSync(configPath, config)
  const child = spawn(nginxBin, ['-c', configPath, '-p', directory, '-g', 'daemon off;'],
    { stdio: ['ignore', 'pipe', 'pipe'] })
  let stderr = ''
  child.stderr.on('data', (chunk) => { stderr += chunk })
  t.after(() => { child.kill('SIGTERM') })
  return { child, stderr: () => stderr }
}

async function waitReady(child, base, stderr) {
  const deadline = Date.now() + 10000
  for (;;) {
    if (child.exitCode !== null) throw new Error(`nginx exited early:\n${stderr()}`)
    try {
      const response = await fetch(`${base}/healthz`)
      if (response.ok) return
    } catch { /* not listening yet */ }
    if (Date.now() > deadline) throw new Error(`nginx did not become ready:\n${stderr()}`)
    await new Promise((resolve) => setTimeout(resolve, 50))
  }
}

async function get(base, path) {
  const response = await fetch(base + path, { redirect: 'manual' })
  return { status: response.status, location: response.headers.get('location'),
    headers: response.headers, body: await response.text() }
}

test('container nginx: root redirect, API, health and downloads', { skip: nginxSkip }, async (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'cdnca-root-container-'))
  t.after(() => rmSync(directory, { recursive: true, force: true }))
  chmodSync(directory, 0o755) // nginx workers do not run as the test user
  const port = await freePort()
  const apiPort = await upstream(t)
  const web = join(directory, 'web')
  const downloads = join(directory, 'cdnca')
  write(join(web, 'index.html'), 'console-shell\n')
  write(join(downloads, 'downloads/file.txt'), 'download-body\n')
  write(join(directory, 'gateway-ca.pem'), 'gateway-ca\n')
  for (const name of ['client_temp', 'proxy_temp', 'fastcgi_temp', 'uwsgi_temp', 'scgi_temp']) {
    mkdirSync(join(directory, name), { recursive: true })
  }
  // The shipped configuration, with only paths, the listener and the API
  // upstream pointed at this fixture.
  const config = containerConfig
    .replace('pid /var/run/nginx.pid;', `pid ${join(directory, 'nginx.pid')};`)
    .replace('error_log /dev/stderr warn;', `error_log ${join(directory, 'error.log')} warn;`)
    .replace('include /etc/nginx/mime.types;', '')
    .replaceAll('/var/cache/nginx/', `${directory}/`)
    .replace('access_log /dev/stdout cdnca;', `access_log ${join(directory, 'access.log')} cdnca;`)
    .replace('listen 8080 default_server;', `listen 127.0.0.1:${port} default_server;`)
    .replace('listen [::]:8080 default_server;', '')
    .replace('root /usr/share/nginx/html;', `root ${web};`)
    .replace('root /usr/share/cdnca;', `root ${downloads};`)
    .replace('alias /run/cdnca-gateway/root-ca-cert.pem;', `alias ${join(directory, 'gateway-ca.pem')};`)
    .replaceAll('http://control-api:8080', `http://127.0.0.1:${apiPort}`)
  assert.doesNotMatch(config, /\/var\/run|\/var\/cache|\/usr\/share|http:\/\/control-api/)
  const { child, stderr } = await startNginx(t, directory, config)
  const base = `http://127.0.0.1:${port}`
  await waitReady(child, base, stderr)

  assert.equal((await get(base, '/')).location, '/dashboard/')
  const root = await get(base, '/?a=1&b=2')
  assert.equal(root.status, 302)
  assert.equal(root.location, '/dashboard/?a=1&b=2')
  const api = await get(base, '/v1/ping?x=1')
  assert.equal(api.status, 200)
  assert.equal(api.body, 'upstream:/v1/ping?x=1\n')
  assert.equal((await get(base, '/healthz')).body, 'ok\n')
  const download = await get(base, '/downloads/file.txt')
  assert.equal(download.status, 200)
  assert.equal(download.body, 'download-body\n')
  const dashboard = await get(base, '/dashboard/')
  assert.equal(dashboard.status, 200)
  assert.equal(dashboard.body, 'console-shell\n')
})

test('native nginx: theme, website, neither, API, health and downloads', { skip: nginxSkip }, async (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'cdnca-root-native-'))
  t.after(() => rmSync(directory, { recursive: true, force: true }))
  chmodSync(directory, 0o755) // nginx workers do not run as the test user
  const port = await freePort()
  const apiPort = await upstream(t)
  const data = join(directory, 'data')
  const web = join(directory, 'web')
  const native = join(directory, 'native')
  write(join(web, 'index.html'), 'console-shell\n')
  write(join(data, 'downloads/gateway-ca.pem'), 'gateway-ca\n')
  write(join(data, 'downloads/file.txt'), 'download-body\n')
  write(join(native, 'current/static/web/downloads/install-node.sh'), 'node-installer\n')
  write(join(directory, 'mime.types'), '')

  // Render write_nginx_config exactly as a fresh install does, with the
  // production paths pointed at this fixture (nginx -t stubbed out; the
  // transformed configuration is validated by really starting nginx).
  const writer = installer.match(/write_nginx_config\(\) \{[\s\S]*?^\}\n\n(?=setup_web\(\))/m)?.[0]
  assert.ok(writer, 'write_nginx_config exists')
  const renderedPath = join(directory, 'rendered.conf')
  // The captured block also defines the helpers below write_nginx_config,
  // so the fixture stubs come after it and override them.
  const rendered = spawnSync('bash', ['-c', [
    'set -Eeuo pipefail',
    writer,
    'control_nginx_bin() { printf true; }',
    'control_nginx_mime_types() { printf %s "$MIME_TYPES"; }',
    'control_brotli_static_available() { false; }',
    'node_download_server() { :; }',
    'write_nginx_config',
  ].join('\n')], {
    encoding: 'utf8',
    env: { ...process.env, MIME_TYPES: join(directory, 'mime.types'), NGINX_CONF: renderedPath,
      NGINX_RUNTIME_DIR: join(directory, 'runtime'), DATA_DIR: data, DOWNLOAD_DIR: join(data, 'downloads'),
      WEB_ROOT: web, NATIVE_ROOT: native, WEB_LISTEN: '443', WEB_REAL_IP: '', INSTALL_ENV: '',
      ORIGIN_AUTH: 'false', GATEWAY_HOST: 'localhost', GATEWAY_AGENT_PORT: '20407',
      PUBLIC_CERT_PATH: join(directory, 'cert.pem'), PUBLIC_KEY_PATH: join(directory, 'key.pem'),
      NGINX_BROTLI_STATIC_MODULE: '/nonexistent/brotli.so' },
  })
  assert.equal(rendered.status, 0, rendered.stderr)
  // Only the listener/TLS, the plan-source include and the API upstream are
  // fixture-adjusted; every location under test is the installer's own.
  const config = readFileSync(renderedPath, 'utf8')
    .replace('listen 443 ssl http2;', `listen 127.0.0.1:${port};`)
    .replace(/^.*ssl_(?:certificate|protocols).*$/gm, '')
    .replace('    include /etc/cdnca-upgrade/plan-source-nginx.conf;\n', '')
    .replace('error_log stderr warn;', `error_log ${join(directory, 'error.log')} warn;`)
    .replace('http {\n', `http {\n    access_log ${join(directory, 'access.log')};\n`)
    .replaceAll('http://127.0.0.1:8080', `http://127.0.0.1:${apiPort}`)
  assert.doesNotMatch(config, /ssl_certificate|ssl_protocols|plan-source|127\.0\.0\.1:8080/)
  const { child, stderr } = await startNginx(t, directory, config)
  const base = `http://127.0.0.1:${port}`
  await waitReady(child, base, stderr)

  // Neither a theme bundle nor the built-in website: / redirects, query kept.
  const bare = await get(base, '/?a=1&b=2')
  assert.equal(bare.status, 302)
  assert.equal(bare.location, '/dashboard/?a=1&b=2')
  assert.equal((await get(base, '/')).location, '/dashboard/')
  // API, health and downloads are unaffected in that state.
  const api = await get(base, '/v1/ping?x=1')
  assert.equal(api.status, 200)
  assert.equal(api.body, 'upstream:/v1/ping?x=1\n')
  assert.equal((await get(base, '/healthz')).body, 'ok\n')
  assert.equal((await get(base, '/health/ready')).body, 'upstream:/health/ready\n')
  assert.equal((await get(base, '/downloads/file.txt')).body, 'download-body\n')
  assert.equal((await get(base, '/downloads/install-node.sh')).body, 'node-installer\n')

  // Built-in website only: it answers /, no redirect.
  write(join(web, 'site/index.html'), 'website-home\n')
  const website = await get(base, '/?a=1')
  assert.equal(website.status, 200)
  assert.equal(website.body, 'website-home\n')

  // Theme bundle (with the website still present): the bundle wins, under
  // the /site/t/ sandbox CSP.
  write(join(data, 'site-themes/current.html'), 'theme-home\n')
  const theme = await get(base, '/')
  assert.equal(theme.status, 200)
  assert.equal(theme.body, 'theme-home\n')
  assert.match(theme.headers.get('content-security-policy') ?? '', /^sandbox /)

  // Theme bundle only: still the bundle, no redirect.
  rmSync(join(web, 'site/index.html'))
  const themeOnly = await get(base, '/?a=1')
  assert.equal(themeOnly.status, 200)
  assert.equal(themeOnly.body, 'theme-home\n')
})
