#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0

import { randomUUID } from 'node:crypto'
import {
  closeSync,
  constants,
  fchmodSync,
  fsyncSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { basename, dirname, join } from 'node:path'
import {
  ALGORITHMS,
  exportPrivateKey,
  exportPublicKey,
  generateKeyPair,
  validateToken,
  verifyToken,
  type AlgClass,
  type HdpAlg,
  type TrustedKey,
  type VerificationPolicy,
  type VerificationResult,
} from '@helixar_ai/hdp'

const POLICIES: readonly VerificationPolicy[] = ['legacy', 'transition', 'strict']
const DEFAULT_STATUS = 'active'

class UsageError extends Error {}

interface ParsedArgs {
  options: Map<string, string>
  positionals: string[]
}

function printUsage(): void {
  console.error('Usage: hdp keygen --alg <HdpAlg> [--kid <id>] --out <file> [--format hdp|jwk]')
  console.error('       hdp verify --pub <file|b64url> --alg <HdpAlg> [--status active|retired] [--policy legacy|transition|strict] <token.json>')
  console.error('       hdp inspect [--pub <file|b64url> --alg <HdpAlg>] <token.json>')
}

function parseArgs(args: string[]): ParsedArgs {
  const options = new Map<string, string>()
  const positionals: string[] = []
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]
    if (!arg.startsWith('--')) {
      positionals.push(arg)
      continue
    }
    const name = arg.slice(2)
    if (name === 'force') {
      if (options.has(name)) throw new UsageError('option --force was provided more than once')
      options.set(name, 'true')
      continue
    }
    const value = args[i + 1]
    if (!name || value === undefined || value.startsWith('--')) {
      throw new UsageError(`missing value for ${arg}`)
    }
    if (options.has(name)) throw new UsageError(`option --${name} was provided more than once`)
    options.set(name, value)
    i++
  }
  return { options, positionals }
}

function rejectUnknownOptions(options: Map<string, string>, allowed: readonly string[]): void {
  for (const name of options.keys()) {
    if (!allowed.includes(name)) throw new UsageError(`unknown option --${name}`)
  }
}

function requiredOption(options: Map<string, string>, name: string): string {
  const value = options.get(name)
  if (value === undefined || value.length === 0) throw new UsageError(`--${name} is required`)
  return value
}

function isHdpAlg(value: string): value is HdpAlg {
  return Object.prototype.hasOwnProperty.call(ALGORITHMS, value)
}

function parseAlg(value: string): HdpAlg {
  if (!isHdpAlg(value)) throw new UsageError(`unsupported algorithm '${value}'`)
  return value
}

function parsePolicy(value: string): VerificationPolicy {
  if (value === 'legacy' || value === 'transition' || value === 'strict') return value
  throw new UsageError(`unsupported policy '${value}'`)
}

function parseStatus(value: string): TrustedKey['status'] {
  if (value === 'active' || value === 'retired') return value
  throw new UsageError(`unsupported key status '${value}'`)
}

function parseObject(raw: string, description: string): Record<string, unknown> {
  let value: unknown
  try {
    value = JSON.parse(raw)
  } catch (error) {
    throw new UsageError(`${description} is not valid JSON: ${error instanceof Error ? error.message : String(error)}`)
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new UsageError(`${description} must be a JSON object`)
  }
  return value as Record<string, unknown>
}

function decodeBase64url(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new UsageError('public key must be unpadded base64url')
  const decoded = Buffer.from(value, 'base64url')
  if (decoded.toString('base64url') !== value) throw new UsageError('public key must be canonical unpadded base64url')
  return new Uint8Array(decoded)
}

interface PublicKeyInput {
  publicKey: Uint8Array
  kid?: string
}

function readPublicKey(value: string): PublicKeyInput {
  let raw: string
  try {
    raw = readFileSync(value, 'utf8').trim()
  } catch {
    return { publicKey: decodeBase64url(value) }
  }

  if (!raw.startsWith('{')) return { publicKey: decodeBase64url(raw) }
  const record = parseObject(raw, 'public key file')
  const encoded = typeof record.pub === 'string'
    ? record.pub
    : typeof record.x === 'string'
      ? record.x
      : undefined
  if (encoded === undefined) throw new UsageError('public key file must contain pub or x')
  if (record.kid !== undefined && typeof record.kid !== 'string') {
    throw new UsageError('public key file kid must be a string')
  }
  if (record.kty !== undefined && (record.kty !== 'OKP' || record.crv !== 'Ed25519')) {
    throw new UsageError('JWK public key must use kty OKP and crv Ed25519')
  }
  return {
    publicKey: decodeBase64url(encoded),
    ...(typeof record.kid === 'string' ? { kid: record.kid } : {}),
  }
}

function readTokenFile(path: string): string {
  try {
    return readFileSync(path, 'utf8')
  } catch (error) {
    throw new UsageError(`cannot read token file '${path}': ${error instanceof Error ? error.message : String(error)}`)
  }
}

function trustedKey(pub: string, alg: HdpAlg, status: TrustedKey['status']): TrustedKey {
  const imported = readPublicKey(pub)
  return {
    alg,
    publicKey: imported.publicKey,
    status,
    ...(imported.kid === undefined ? {} : { kid: imported.kid }),
  }
}

function writeExclusiveFile(path: string, serialized: string): void {
  const fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600)
  let complete = false
  try {
    fchmodSync(fd, 0o600)
    writeFileSync(fd, serialized, 'utf8')
    fsyncSync(fd)
    complete = true
  } finally {
    closeSync(fd)
    if (!complete) {
      try {
        unlinkSync(path)
      } catch {
        // Preserve the file write error.
      }
    }
  }
}

function writeKeyFile(path: string, value: Record<string, unknown>, force: boolean): void {
  const serialized = `${JSON.stringify(value, null, 2)}\n`
  if (!force) {
    try {
      writeExclusiveFile(path, serialized)
    } catch (error) {
      if (typeof error === 'object' && error !== null && 'code' in error && error.code === 'EEXIST') {
        throw new UsageError(`output file '${path}' already exists; pass --force to replace it`)
      }
      throw error
    }
  } else {
    const temporaryPath = join(dirname(path), `.${basename(path)}.${randomUUID()}.tmp`)
    try {
      writeExclusiveFile(temporaryPath, serialized)
      renameSync(temporaryPath, path)
    } catch (error) {
      try {
        unlinkSync(temporaryPath)
      } catch {
        // Preserve the file write or rename error.
      }
      throw error
    }
  }
  console.log(`Wrote key file: ${path}`)
}

async function keygen(args: string[]): Promise<number> {
  const { options, positionals } = parseArgs(args)
  rejectUnknownOptions(options, ['alg', 'kid', 'out', 'format', 'force'])
  if (positionals.length !== 0) throw new UsageError('keygen does not accept a token path')
  const alg = parseAlg(requiredOption(options, 'alg'))
  const out = requiredOption(options, 'out')
  const format = options.get('format') ?? 'hdp'
  if (format !== 'hdp' && format !== 'jwk') throw new UsageError(`unsupported key format '${format}'`)
  if (format === 'jwk' && alg !== 'Ed25519') throw new UsageError('JWK export supports Ed25519 only')
  const suppliedKid = options.get('kid')
  if (suppliedKid !== undefined && suppliedKid.length === 0) throw new UsageError('--kid must not be empty')
  const kid = suppliedKid ?? randomUUID()

  const keys = await generateKeyPair(alg)
  if (format === 'jwk') {
    writeKeyFile(out, {
      kty: 'OKP',
      crv: 'Ed25519',
      x: exportPublicKey(keys.publicKey),
      d: exportPrivateKey(keys.privateKey),
      kid,
    }, options.has('force'))
  } else {
    writeKeyFile(out, {
      alg,
      kid,
      pub: exportPublicKey(keys.publicKey),
      priv: exportPrivateKey(keys.privateKey),
    }, options.has('force'))
  }
  return 0
}

function requireSingleToken(positionals: string[], command: string): string {
  if (positionals.length !== 1 || positionals[0].length === 0) {
    throw new UsageError(`${command} requires exactly one token.json path`)
  }
  return positionals[0]
}

function reportVerificationResult(result: VerificationResult): number {
  if (!result.valid) {
    console.error(`Verification failed: failedStep=${result.failedStep} error=${result.error.code}: ${result.error.message}`)
    return 1
  }
  console.log(`algorithmClass: ${result.algorithmClass}`)
  if (result.algorithmClass === 'classical') {
    console.log('Warning: classical algorithm accepted under the selected policy.')
  }
  return 0
}

async function verify(args: string[]): Promise<number> {
  const { options, positionals } = parseArgs(args)
  rejectUnknownOptions(options, ['pub', 'alg', 'status', 'policy'])
  const tokenPath = requireSingleToken(positionals, 'verify')
  const alg = parseAlg(requiredOption(options, 'alg'))
  const pub = requiredOption(options, 'pub')
  const status = options.has('status') ? parseStatus(options.get('status')!) : DEFAULT_STATUS
  const policy = options.has('policy') ? parsePolicy(options.get('policy')!) : 'transition'
  const token = readTokenFile(tokenPath)
  const result = await verifyToken(token, { key: trustedKey(pub, alg, status), policy })
  return reportVerificationResult(result)
}

function acceptsPolicy(algorithmClass: AlgClass, policy: VerificationPolicy, status: TrustedKey['status']): boolean {
  if (policy === 'legacy') return true
  if (algorithmClass === 'composite') return true
  return policy === 'transition' && status === 'active'
}

function serializedResult(result: VerificationResult): Record<string, unknown> {
  if (result.valid) return result
  return {
    valid: false,
    failedStep: result.failedStep,
    error: { code: result.error.code, message: result.error.message },
  }
}

async function inspect(args: string[]): Promise<number> {
  const { options, positionals } = parseArgs(args)
  rejectUnknownOptions(options, ['pub', 'alg'])
  const tokenPath = requireSingleToken(positionals, 'inspect')
  const hasPub = options.has('pub')
  const hasAlg = options.has('alg')
  if (hasPub !== hasAlg) throw new UsageError('inspect requires --pub and --alg together')

  const raw = readTokenFile(tokenPath)
  let token: unknown
  try {
    token = JSON.parse(raw)
    validateToken(token)
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    console.error(`Invalid token: ${message}`)
    return 1
  }
  if (typeof token !== 'object' || token === null || Array.isArray(token)) {
    console.error('Invalid token: token must be a JSON object')
    return 1
  }

  const tokenRecord = token as Record<string, unknown>
  const signature = tokenRecord.signature as Record<string, unknown>
  const algValue = typeof signature.alg === 'string' ? signature.alg : ''
  const info = isHdpAlg(algValue) ? ALGORITHMS[algValue] : undefined
  const algorithmClass = info?.class ?? 'unknown'
  const chainCount = Array.isArray(tokenRecord.chain) ? tokenRecord.chain.length : 0
  const version = typeof tokenRecord.hdp === 'string' ? tokenRecord.hdp : 'unknown'
  const versionMatchesAlg = info !== undefined && info.versions.includes(version as '0.1' | '0.2')
  const status: TrustedKey['status'] = DEFAULT_STATUS
  const acceptedPolicies = versionMatchesAlg
    ? POLICIES.filter(policy => acceptsPolicy(info.class, policy, status))
    : []

  console.log(`version: ${version}`)
  console.log(`alg: ${algValue || 'unknown'}`)
  console.log(`algorithmClass: ${algorithmClass}`)
  console.log(`hopCount: ${chainCount}`)
  console.log(`acceptedPolicies: ${acceptedPolicies.join(', ')}`)
  if (info?.class === 'classical') {
    console.log('transition requires an active key for a classical algorithm.')
  }

  if (hasPub && hasAlg) {
    const trusted = trustedKey(requiredOption(options, 'pub'), parseAlg(requiredOption(options, 'alg')), status)
    for (const policy of POLICIES) {
      const result = await verifyToken(raw, { key: trusted, policy })
      console.log(`${policy}: ${JSON.stringify(serializedResult(result))}`)
    }
  }
  return 0
}

async function main(): Promise<void> {
  const [command, ...args] = process.argv.slice(2)
  if (command === undefined) throw new UsageError('a command is required')
  let status: number
  if (command === 'keygen') status = await keygen(args)
  else if (command === 'verify') status = await verify(args)
  else if (command === 'inspect') status = await inspect(args)
  else throw new UsageError(`unknown command '${command}'`)
  process.exitCode = status
}

main().catch(error => {
  if (error instanceof UsageError) {
    console.error(`Usage error: ${error.message}`)
    printUsage()
  } else {
    console.error(`Error: ${error instanceof Error ? error.message : String(error)}`)
  }
  process.exitCode = 2
})
