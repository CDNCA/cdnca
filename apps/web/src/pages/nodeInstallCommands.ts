import type { NodeInstallGateway } from '../api/nodes'
import { installAddress, installServerName } from './nodeInstallNetwork'
import { buildInstallerCommand, quoteShellArgument as quote } from '@cdnca/ui/installer-command'

function publicOrigin(value: string): URL {
  const url = new URL(value)
  if (url.username || url.password || url.search || url.hash || url.pathname !== '/' ||
      (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)))) {
    throw new Error('invalid installation origin')
  }
  return url
}

// The copied command stays short: install-node.sh reads the upgrade trust pin,
// Gateway endpoints and download fallback from this console over HTTPS, and
// keeps verifying every artifact signature and checksum itself.
// __CDNCA_CONTROL_CA_SHA256__ pins /downloads/gateway-ca.pem
// when this console serves the installer-generated self-signed root; it is
// empty for a publicly trusted certificate.
export type InstallRuntime = { __CDNCA_NODE_UPGRADE_TRUST_SHA256__?: string; __CDNCA_CONTROL_CA_SHA256__?: string }

const registrationCredentialPattern = /^nrk1\.[0-9a-f]{32}\.[A-Za-z0-9_-]{43}$/

// One command for every node: the host registers itself with the scope-level
// credential and appears as pending ("待初始化"); nothing is created here.
// The credential reaches the installer on stdin through the shell's printf
// builtin, so it never appears in a process argument list (ps). The installer
// is downloaded to a temporary file and checked before it runs; the command
// returns the installer's own exit status (packages/cdnca-ui/src/installerCommand.ts).
// language: console UI language; an English UI adds --lang en, a Chinese one --lang zh.
// gateway (the node connects to the Gateway IP directly): the console's
// published direct Gateway entry, the same values as node-install-defaults; absent
// for a ws (CDN tunnel) console, whose command stays unchanged.
export function buildNodeInstallCommand(credential: string, origin: string, runtime: InstallRuntime = {}, language?: string,
  gateway?: NodeInstallGateway): string {
  if (!registrationCredentialPattern.test(credential)) throw new Error('invalid registration credential')
  return installerCommand('--registration-key-stdin', credential, origin, runtime, language, gateway)
}

// Raw one-time token of POST /v1/nodes/{id}/enrollment-tokens (32 random bytes, base64url).
const enrollmentTokenPattern = /^[A-Za-z0-9_-]{43}$/

// 重装此节点: the same command with the node's one-time re_enrollment token on
// stdin instead of the registration key. The installer skips registration and
// enrolls as that node, keeping its ID and settings.
export function buildNodeReinstallCommand(token: string, origin: string, runtime: InstallRuntime = {}, language?: string,
  gateway?: NodeInstallGateway): string {
  if (!enrollmentTokenPattern.test(token)) throw new Error('invalid enrollment token')
  return installerCommand('--enrollment-token-stdin', token, origin, runtime, language, gateway)
}

function installerCommand(secretFlag: string, secret: string, origin: string, runtime: InstallRuntime, language?: string,
  gateway?: NodeInstallGateway): string {
  // Published by install-control.sh together with node-install-defaults; a
  // console without it cannot hand out an upgradable node.
  if (!/^[0-9a-f]{64}$/.test(runtime.__CDNCA_NODE_UPGRADE_TRUST_SHA256__ ?? '')) throw new Error('invalid upgrade trust digest')
  const control = publicOrigin(origin).origin
  const caDigest = runtime.__CDNCA_CONTROL_CA_SHA256__ ?? ''
  if (caDigest !== '' && !/^[0-9a-f]{64}$/.test(caDigest)) throw new Error('invalid control-plane CA digest')
  if (gateway !== undefined && (!installAddress(gateway?.enrollment_address) || !installAddress(gateway.address) ||
      !installServerName(gateway.server_name))) throw new Error('invalid gateway entry')
  const gatewayArgs = gateway ? ` --gateway-enrollment-address ${quote(gateway.enrollment_address)} --gateway-address ${quote(gateway.address)}` +
    ` --gateway-server-name ${quote(gateway.server_name)} --gateway-transport grpc` : ''
  return buildInstallerCommand({
    urls: [`${control}/downloads/install-node.sh`], protocols: '=https', label: '[cdnca-edge]',
    args: `--control-plane ${quote(control)} ${secretFlag}${gatewayArgs}`, stdinSecret: secret, language,
    controlPlaneCA: caDigest ? { url: `${control}/downloads/gateway-ca.pem`, sha256: caDigest } : undefined,
  })
}
