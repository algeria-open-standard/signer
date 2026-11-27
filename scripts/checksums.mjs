// Writes CHECKSUMS: the SHA-256 of each build that is published, measured on
// the built file itself, so that nothing of it is ever typed by hand.
//
//   node scripts/checksums.mjs
//
// It reads the builds in bin/ (aos-signer.exe, and aos-signer on Linux), names
// each as it is published (aos-signer-<version>-<system>-amd64), and replaces
// the line of that name in CHECKSUMS. Lines of other versions are kept.
// The version is the one in internal/core/core.go, or AOS_SIGNER_VERSION.
//
// The site of the key directory copies the same executable and shows the same
// value beside its download; its own script refuses to build when the two differ.
import { createHash } from 'node:crypto'
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const out = path.join(root, 'CHECKSUMS')
const version = process.env.AOS_SIGNER_VERSION ?? /const Version = "([^"]+)"/.exec(readFileSync(path.join(root, 'internal', 'core', 'core.go'), 'utf8'))?.[1]
if (!version) throw new Error('the version was not found in internal/core/core.go: set AOS_SIGNER_VERSION')

const builds = [
  ['aos-signer.exe', `aos-signer-${version}-windows-amd64.exe`],
  ['aos-signer', `aos-signer-${version}-linux-amd64`],
]

// what is already listed: version, size, sha-256, file
const lines = new Map()
if (existsSync(out)) {
  for (const line of readFileSync(out, 'utf8').split(/\r?\n/)) {
    const parts = line.trim().split(/\s+/)
    if (parts.length === 4 && !line.startsWith('#')) lines.set(parts[3], parts)
  }
}

let measured = 0
for (const [built, published] of builds) {
  const file = path.join(root, 'bin', built)
  if (!existsSync(file)) continue
  const sha256 = createHash('sha256').update(readFileSync(file)).digest('hex')
  lines.set(published, [version, String(statSync(file).size), sha256, published])
  console.log(`${published}: ${statSync(file).size} bytes, sha-256 ${sha256}`)
  measured++
}
if (!measured) throw new Error('no build in bin/: build the application first (see README.md)')

const head = [
  '# AOS Signer: the SHA-256 of each published build.',
  '# Written by scripts/checksums.mjs from the built files. Do not edit by hand.',
  '# The site of the key directory shows the same value beside its download.',
  '#',
  '# To check a file on Windows, in PowerShell:',
  '#   (Get-FileHash .\\<file> -Algorithm SHA256).Hash.ToLower()',
  '# On Linux:',
  '#   sha256sum <file>',
  '#',
  '# version  size in bytes  sha-256  file',
]
const body = [...lines.values()].sort((a, b) => a[3].localeCompare(b[3])).map((p) => p.join('  '))
writeFileSync(out, [...head, ...body].join('\n') + '\n')
