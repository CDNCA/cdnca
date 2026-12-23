import { createHash, createPublicKey } from 'node:crypto'
import * as fs from 'node:fs'
import * as path from 'node:path'
import { fileURLToPath } from 'node:url'

// Bind both the release identity and the Ed25519 SPKI. The mixed artifact list
// remains the content trust store, not an authority to issue program releases.
export function cePackageSignerPin(keyID, pem) {
  if (typeof keyID !== 'string' || !/^[A-Za-z0-9._-]{1,128}$/.test(keyID) ||
      !/^-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/=\n]+-----END PUBLIC KEY-----\n?$/.test(pem)) throw new Error('invalid CE package signer')
  const key = createPublicKey(pem)
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('CE package signer must be Ed25519')
  return createHash('sha256').update(keyID + '\n').update(key.export({ type: 'spki', format: 'der' })).digest('hex')
}

export function renderCEInstaller(filename, keyID, publicKeyPath) {
  if (!fs.lstatSync(filename, { throwIfNoEntry: false })?.isFile()) throw new Error('release must include the node installer')
  const template = fs.readFileSync(filename, 'utf8')
  if (!template.startsWith('#!/usr/bin/env bash\n')) throw new Error('release must include the node installer')
  if (!keyID && !publicKeyPath) return template // legacy v1, independent local trust only
  if (!path.isAbsolute(publicKeyPath ?? '') || !fs.lstatSync(publicKeyPath).isFile()) throw new Error('independent artifact trust is required')
  const pin = cePackageSignerPin(keyID, fs.readFileSync(publicKeyPath, 'utf8'))
  const marker = 'readonly CDNCA_CE_PACKAGE_SIGNER_SHA256=""'
  if (template.match(/^readonly CDNCA_CE_PACKAGE_SIGNER_SHA256=.*$/gm)?.join('\n') !== marker) throw new Error('invalid CE installer signer placeholder')
  return template.replace(marker, `readonly CDNCA_CE_PACKAGE_SIGNER_SHA256="${pin}"`)
}

export function stageNodeInstaller(source, release, { keyID, artifactPublicKeyPath }) {
  const installer = renderCEInstaller(path.join(source, 'scripts/install-node.sh'), keyID, artifactPublicKeyPath)
  const directory = path.join(release, 'static/web/downloads')
  fs.mkdirSync(directory, { recursive: true })
  fs.writeFileSync(path.join(directory, 'install-node.sh'), installer, { flag: 'wx', mode: 0o644 })
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [source, downloads, keyID, publicKeyPath] = process.argv.slice(2)
  const pem = fs.readFileSync(publicKeyPath, 'utf8')
  const pin = cePackageSignerPin(keyID, pem)
  const { keys } = JSON.parse(fs.readFileSync(path.join(downloads, 'edge-agent/artifacts.json')))
  const matches = keys.filter(k => cePackageSignerPin(keyID, k.public_key_pem) === pin)
  if (matches.length !== 1 || matches[0].key_id !== keyID) throw new Error('CE package signer missing or shared with a content key')
  const trust = JSON.stringify({ version: 1, keys: [{ key_id: keyID, public_key_pem: pem }] }, null, 2) + '\n'
  for (const name of ['control-native/artifacts.json', 'edge-agent/package-signers.json']) {
    fs.writeFileSync(path.join(downloads, name), trust, { flag: 'wx' })
  }
  for (const name of ['install-node.sh', 'install-control.sh']) {
    fs.writeFileSync(path.join(downloads, name), renderCEInstaller(path.join(source, 'scripts', name), keyID, publicKeyPath), { flag: 'wx' })
  }
}
