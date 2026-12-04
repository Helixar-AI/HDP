import { ALGORITHMS, type AlgClass, type HdpAlg, type TrustedKey } from '../crypto/algorithms.js'
import { isCanonicalBase64url, verifyRoot, verifyHop } from '../crypto/verify.js'
import { validateToken } from '../schema/validator.js'
import { parseTokenJson } from '../transport/http.js'
import { contentAddressedReference } from '../transport/token-reference.js'
import type { HopRecord } from '../types/chain.js'
import type { HdpToken } from '../types/token.js'
import {
  HdpAlgorithmNotAcceptedError,
  HdpAlgorithmVersionMismatchError,
  HdpChainIntegrityError,
  HdpError,
  HdpKeyAlgorithmMismatchError,
  HdpMaxHopsExceededError,
  HdpSchemaError,
  HdpSignatureInvalidError,
  HdpUnsupportedVersionError,
  HdpVersionMismatchError,
} from '../types/errors.js'

export type IntegrityStep = 0 | 1 | 2 | 3 | 4 | 5
export type VerificationPolicy = 'legacy' | 'transition' | 'strict'

/** A valid token object or serialized JSON token. Unknown runtime values report input-validation failure. */
export type TokenInput = HdpToken | string

export interface VerificationOptions {
  publicKey?: Uint8Array
  key?: TrustedKey | ((kid: string) => TrustedKey | undefined)
  policy?: VerificationPolicy
}

export type VerificationResult =
  | { valid: true; algorithmClass: AlgClass }
  | { valid: false; failedStep: IntegrityStep; error: HdpError }

export interface AuditOptions {
  publicKey?: Uint8Array
  key?: TrustedKey | ((kid: string) => TrustedKey | undefined)
  policy?: VerificationPolicy
  sessionId?: string
  linkedRecordRelationship?: 'supersession' | 'joint_approval'
  pohVerifier?: (credential: string, token: HdpToken) => boolean | Promise<boolean>
}

export interface AuditReport {
  integrity:
    | { status: 'valid' }
    | { status: 'invalid'; failedStep: IntegrityStep; error: HdpError }
    | { status: 'unverified' }
    | { status: 'unverified'; reason: 'algorithm_not_accepted' }
  signatureAlgorithm: { alg: HdpAlg; class: AlgClass } | null
  recordingPeriod:
    | { status: 'within_period' }
    | { status: 'recorded_after_period'; hopSeqs: number[] }
    | { status: 'not_checked' }
  session: { status: 'match' | 'mismatch' | 'not_checked' }
  linkedRecords:
    | { status: 'none' }
    | { status: 'linked'; parentTokenId: string; relationship: 'supersession' | 'joint_approval' | 'unknown' }
    | { status: 'not_checked' }
  poh: { status: 'verified' | 'failed' | 'not_checked' }
}

export const SUPPORTED_VERSIONS = new Set(['0.1', '0.2'])

type UnknownRecord = Record<string, unknown>

function isRecord(value: unknown): value is UnknownRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function schemaError(detail: string): HdpSchemaError {
  return new HdpSchemaError(detail)
}

function isRegisteredAlg(alg: unknown): alg is HdpAlg {
  return typeof alg === 'string' && Object.prototype.hasOwnProperty.call(ALGORITHMS, alg)
}

function versionErrorFor(token: HdpToken): HdpError | undefined {
  if (!SUPPORTED_VERSIONS.has(token.hdp)) {
    return new HdpUnsupportedVersionError(token.hdp)
  }
  if (token.header.version !== token.hdp) {
    return new HdpVersionMismatchError(token.hdp, token.header.version)
  }
  if (isRegisteredAlg(token.signature.alg) && !ALGORITHMS[token.signature.alg].versions.includes(token.hdp)) {
    return new HdpAlgorithmVersionMismatchError(token.signature.alg, token.hdp)
  }
  return undefined
}

function validateVerifierInput(input: unknown): { token?: HdpToken; error?: HdpError } {
  let candidate = input
  try {
    if (typeof input === 'string') {
      candidate = parseTokenJson(input)
    } else {
      validateToken(input)
    }
  } catch (error) {
    if (error instanceof HdpError) return { error }
    return { error: schemaError(error instanceof Error ? error.message : String(error)) }
  }

  if (!isRecord(candidate)) return { error: schemaError('token must be a JSON object') }

  const header = candidate.header
  if (!isRecord(header)) return { error: schemaError('header must be an object') }

  const signature = candidate.signature
  if (!isRecord(signature)) return { error: schemaError('signature must be an object') }
  if (typeof signature.kid !== 'string' || typeof signature.value !== 'string') {
    return { error: schemaError('signature.kid and signature.value must be strings') }
  }
  if (!isCanonicalBase64url(signature.value)) {
    return { error: schemaError('signature.value must use canonical unpadded base64url') }
  }

  const chain = candidate.chain
  if (!Array.isArray(chain)) return { error: schemaError('chain must be an array') }
  for (let i = 0; i < chain.length; i++) {
    const hop = chain[i]
    if (!isRecord(hop) || typeof hop.hop_signature !== 'string') {
      return { error: schemaError(`chain[${i}].hop_signature must be a string`) }
    }
    if (!isCanonicalBase64url(hop.hop_signature)) {
      return { error: schemaError(`chain[${i}].hop_signature must use canonical unpadded base64url`) }
    }
  }
  const scope = candidate.scope
  if (!isRecord(scope)) return { error: schemaError('scope must be an object') }

  return { token: candidate as unknown as HdpToken }
}

function resolveTrustedKey(token: HdpToken, opts: VerificationOptions): { key?: TrustedKey; error?: HdpError } {
  const hasPublicKey = opts.publicKey !== undefined
  const hasKey = opts.key !== undefined
  if (hasPublicKey === hasKey) {
    return { error: new HdpKeyAlgorithmMismatchError('no trusted key') }
  }

  let key: TrustedKey | undefined
  if (hasPublicKey) {
    key = { alg: 'Ed25519', publicKey: opts.publicKey!, status: 'active' }
  } else {
    try {
      key = typeof opts.key === 'function' ? opts.key(token.signature.kid) : opts.key
    } catch {
      key = undefined
    }
  }

  if (!key) return { error: new HdpKeyAlgorithmMismatchError('no trusted key') }
  if (!isRegisteredAlg(key.alg) || !(key.publicKey instanceof Uint8Array)) {
    return { error: new HdpKeyAlgorithmMismatchError('trusted key algorithm or public key is invalid') }
  }

  const info = ALGORITHMS[key.alg]
  if (key.publicKey.length !== info.publicKeyLength) {
    return { error: new HdpKeyAlgorithmMismatchError(`key length is invalid for ${key.alg}`) }
  }
  if (token.signature.alg !== key.alg) {
    return { error: new HdpKeyAlgorithmMismatchError(`token algorithm ${token.signature.alg} does not match trusted key algorithm ${key.alg}`) }
  }
  if (key.kid !== undefined && token.signature.kid !== key.kid) {
    return { error: new HdpKeyAlgorithmMismatchError(`token kid ${token.signature.kid} does not match trusted key kid ${key.kid}`) }
  }
  return { key }
}

function policyAccepts(policy: VerificationPolicy | undefined, key: TrustedKey): boolean {
  const selected = policy ?? 'transition'
  const info = ALGORITHMS[key.alg]
  const validStatus = key.status === 'active' || key.status === 'retired'
  if (!validStatus) return false
  if (selected === 'legacy') return true
  if (selected === 'strict') return info.class === 'composite'
  if (selected === 'transition') return info.class === 'composite' || key.status === 'active'
  return false
}

function validateChainStructure(token: HdpToken): HdpError | undefined {
  const priorSequences = new Set<number>()
  let previousTimestamp: number | undefined

  for (let i = 0; i < token.chain.length; i++) {
    const hop = token.chain[i]
    const expectedSeq = i + 1
    if (hop.seq !== expectedSeq) {
      return new HdpChainIntegrityError(`seq gap at position ${i}: expected ${expectedSeq}, got ${hop.seq}`)
    }

    if (hop.parent_hop !== 0 && !priorSequences.has(hop.parent_hop)) {
      return new HdpChainIntegrityError(
        `hop ${hop.seq} has invalid parent_hop ${hop.parent_hop}; expected 0 or a prior hop`,
      )
    }

    if (previousTimestamp !== undefined && hop.timestamp < previousTimestamp) {
      return new HdpChainIntegrityError(
        `hop ${hop.seq} timestamp ${hop.timestamp} precedes predecessor timestamp ${previousTimestamp}`,
      )
    }

    priorSequences.add(hop.seq)
    previousTimestamp = hop.timestamp
  }

  return undefined
}

function maxHopsError(token: HdpToken): HdpError | undefined {
  if (token.scope.max_hops !== undefined && token.chain.length > token.scope.max_hops) {
    return new HdpMaxHopsExceededError(token.scope.max_hops)
  }
  return undefined
}

async function verifyRootSignature(token: HdpToken, key: TrustedKey): Promise<HdpError | undefined> {
  const rootValid = await verifyRoot(token as unknown as Record<string, unknown>, token.signature, key)
  if (!rootValid) return new HdpSignatureInvalidError('root signature verification failed')
  return undefined
}

async function verifyHopSignatures(token: HdpToken, key: TrustedKey): Promise<HdpError | undefined> {
  for (let i = 0; i < token.chain.length; i++) {
    const hop = token.chain[i]
    const { hop_signature: currentHopSig, ...unsignedCurrentHop } = hop
    const cumulative = [...token.chain.slice(0, i), unsignedCurrentHop] as HopRecord[]
    if (typeof currentHopSig !== 'string' || currentHopSig.length === 0) {
      return new HdpSignatureInvalidError(`hop ${hop.seq} signature is missing`)
    }
    const hopValid = await verifyHop(cumulative, token.signature.value, currentHopSig, key)
    if (!hopValid) return new HdpSignatureInvalidError(`hop ${hop.seq} signature verification failed`)
  }
  return undefined
}

function failure(failedStep: IntegrityStep, error: HdpError): VerificationResult {
  return { valid: false, failedStep, error }
}

/** Verify record integrity in the six ordered draft -03 steps. */
export async function verifyToken(token: unknown, opts: VerificationOptions = {}): Promise<VerificationResult> {
  try {
    const prepared = validateVerifierInput(token)
    if (prepared.error || !prepared.token) {
      return failure(0, prepared.error ?? schemaError('token could not be validated'))
    }

    const verifiedToken = prepared.token
    const versionError = versionErrorFor(verifiedToken)
    if (versionError) return failure(1, versionError)

    const alg = verifiedToken.signature.alg
    if (!isRegisteredAlg(alg)) {
      return failure(2, new HdpSignatureInvalidError(`unsupported signature algorithm: ${String(alg)}`))
    }
    const algInfo = ALGORITHMS[alg]
    if (!algInfo.implemented) {
      return failure(2, new HdpAlgorithmNotAcceptedError(`${alg} is not implemented by this build`))
    }

    const trusted = resolveTrustedKey(verifiedToken, opts)
    if (trusted.error || !trusted.key) return failure(2, trusted.error ?? new HdpKeyAlgorithmMismatchError())
    if (!policyAccepts(opts.policy, trusted.key)) {
      return failure(2, new HdpAlgorithmNotAcceptedError(`policy '${opts.policy ?? 'transition'}' rejects ${alg}`))
    }

    const rootError = await verifyRootSignature(verifiedToken, trusted.key)
    if (rootError) return failure(2, rootError)

    const chainError = validateChainStructure(verifiedToken)
    if (chainError) return failure(3, chainError)

    const hopError = await verifyHopSignatures(verifiedToken, trusted.key)
    if (hopError) return failure(4, hopError)

    const recordedDepthError = maxHopsError(verifiedToken)
    if (recordedDepthError) return failure(5, recordedDepthError)

    return { valid: true, algorithmClass: algInfo.class }
  } catch (error) {
    return failure(0, schemaError(error instanceof Error ? error.message : String(error)))
  }
}

/** Compute the canonical digest reference for a complete token record. */
export function computeTokenDigest(token: HdpToken): string {
  return contentAddressedReference(token)
}

function signatureAlgorithm(token: HdpToken): AuditReport['signatureAlgorithm'] {
  const alg = token.signature?.alg
  if (!isRegisteredAlg(alg)) return null
  return { alg, class: ALGORITHMS[alg].class }
}

function auditVerificationOptions(opts: AuditOptions): VerificationOptions {
  return {
    ...(opts.publicKey === undefined ? {} : { publicKey: opts.publicKey }),
    ...(opts.key === undefined ? {} : { key: opts.key }),
    ...(opts.policy === undefined ? {} : { policy: opts.policy }),
  }
}

function auditHasTrustInput(opts: AuditOptions): boolean {
  return opts.publicKey !== undefined || opts.key !== undefined
}

function isUnavailableKeyError(error: HdpError): boolean {
  return error.code === 'KEY_ALGORITHM_MISMATCH' && error.message.endsWith('no trusted key')
}

/** Report record integrity and related audit findings without access decisions. */
export async function auditToken(token: unknown, opts: AuditOptions = {}): Promise<AuditReport> {
  const prepared = validateVerifierInput(token)
  if (prepared.error || !prepared.token) {
    return {
      integrity: {
        status: 'invalid',
        failedStep: 0,
        error: prepared.error ?? schemaError('token could not be validated'),
      },
      signatureAlgorithm: null,
      recordingPeriod: { status: 'not_checked' },
      session: { status: 'not_checked' },
      linkedRecords: { status: 'not_checked' },
      poh: { status: 'not_checked' },
    }
  }

  const validatedToken = prepared.token
  let integrity: AuditReport['integrity']
  if (!auditHasTrustInput(opts)) {
    integrity = { status: 'unverified' }
  } else {
    const verification = await verifyToken(validatedToken, auditVerificationOptions(opts))
    if (verification.valid) {
      integrity = { status: 'valid' }
    } else if (verification.error.code === 'ALGORITHM_NOT_ACCEPTED') {
      integrity = { status: 'unverified', reason: 'algorithm_not_accepted' }
    } else if (isUnavailableKeyError(verification.error)) {
      integrity = { status: 'unverified' }
    } else {
      integrity = { status: 'invalid', failedStep: verification.failedStep, error: verification.error }
    }
  }

  const hopSeqs = validatedToken.chain
    .filter(hop => hop.timestamp >= validatedToken.header.expires_at)
    .map(hop => hop.seq)
  const recordingPeriod: AuditReport['recordingPeriod'] = hopSeqs.length > 0
    ? { status: 'recorded_after_period', hopSeqs }
    : { status: 'within_period' }

  const session: AuditReport['session'] = opts.sessionId === undefined
    ? { status: 'not_checked' }
    : { status: validatedToken.header.session_id === opts.sessionId ? 'match' : 'mismatch' }

  const parentTokenId = validatedToken.header.parent_token_id
  const linkedRecords: AuditReport['linkedRecords'] = parentTokenId === undefined
    ? { status: 'none' }
    : {
        status: 'linked',
        parentTokenId,
        relationship: opts.linkedRecordRelationship ?? 'unknown',
      }

  let poh: AuditReport['poh'] = { status: 'not_checked' }
  const credential = validatedToken.principal.poh_credential
  if (credential !== undefined && opts.pohVerifier) {
    try {
      poh = await opts.pohVerifier(credential, validatedToken)
        ? { status: 'verified' }
        : { status: 'failed' }
    } catch {
      poh = { status: 'failed' }
    }
  }

  return {
    integrity,
    signatureAlgorithm: signatureAlgorithm(validatedToken),
    recordingPeriod,
    session,
    linkedRecords,
    poh,
  }
}
