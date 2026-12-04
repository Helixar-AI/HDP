// SPDX-License-Identifier: Apache-2.0
import * as ed from '@noble/ed25519'
import { sha512 } from '@noble/hashes/sha2.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { describe, expect, it, vi } from 'vitest'
import draftExample from '../vectors/pq/draft-04-example.json'
import tokenVectors from '../vectors/pq/hdp-02-tokens.json'
import sizeVectors from '../vectors/pq/sizes.json'
import { generateArtifacts } from '../vectors/pq/generator.js'
import { signHop, signRoot } from '../../src/crypto/sign.js'
import { TokenBuilder } from '../../src/token/builder.js'
import { verifyToken, type VerificationPolicy } from '../../src/token/verifier.js'
import { compositeVerify } from '../../src/crypto/composite.js'
import { canonicalizeFields } from '../../src/crypto/canonical.js'
import type { HdpAlg, TrustedKey } from '../../src/crypto/algorithms.js'
import type { HdpToken } from '../../src/types/token.js'

ed.hashes.sha512 = sha512

const COMPOSITE = 'ML-DSA-65-Ed25519' as const
const TOKEN_ID = '550e8400-e29b-41d4-a716-446655440204'
const ISSUED_AT = Date.parse('2026-12-04T12:00:00.000Z')
const EXPIRES_AT = Date.parse('2026-12-05T12:00:00.000Z')
const ML_DSA_65_SIGNATURE_LENGTH = 3309
const ED25519_ORDER = 2n ** 252n + 27742317777372353535851937790883648493n
const ED25519_FIELD = 2n ** 255n - 19n
const ED25519_IDENTITY = Uint8Array.from([1, ...new Array(31).fill(0)])
const SESSION_ID = 'sess-20261204-pq01'
const KID = 'alice-signing-key-v2'
const PRINCIPAL = {
  id: 'usr_alice_opaque',
  id_type: 'opaque' as const,
  display_name: 'Alice Chen',
}
const SCOPE = {
  intent: 'Analyze Q1 sales data and report.',
  authorized_tools: ['database_read', 'file_write'],
  authorized_resources: ['db://sales/q1-2026', 'file://reports/'],
  data_classification: 'confidential' as const,
  network_egress: false,
  persistence: true,
  max_hops: 10,
}

interface VectorCase {
  id: string
  alg: string
  hdp: string
  token: HdpToken
  key?: { alg: string; publicKey: string; status: string; kid?: string }
  policy: VerificationPolicy
  expect:
    | { valid: true; algorithmClass: 'classical' | 'composite' }
    | { valid: false; failedStep: number; errorCode: string }
}

interface SizeRow {
  alg: string
  hops: number
  jsonBytes: number | { min: number; max: number }
  headerBytes: number | { min: number; max: number }
}

const EXPECTED_VECTOR_IDS = [
  'pos-Ed25519-0',
  'pos-Ed25519-1',
  'pos-Ed25519-3',
  'pos-ML-DSA-65-Ed25519-0',
  'pos-ML-DSA-65-Ed25519-1',
  'pos-ML-DSA-65-Ed25519-3',
  'pos-ML-DSA-87-ES384-0',
  'pos-ML-DSA-87-ES384-1',
  'pos-ML-DSA-87-ES384-3',
  'neg-schema-invalid',
  'neg-unsupported-version',
  'neg-version-mismatch',
  'neg-algorithm-version-mismatch',
  'neg-unregistered-algorithm',
  'neg-unregistered-algorithm-nonstandard-length',
  'neg-no-trusted-key',
  'neg-key-algorithm-mismatch',
  'neg-policy-rejection',
  'neg-root-signature-failure',
  'neg-hop-structure-failure',
  'neg-hop-signature-failure',
  'neg-max-hops-exceeded',
  'neg-ed25519-small-order-a',
  'neg-ed25519-noncanonical-s',
  'neg-ed25519-noncanonical-r',
  'neg-composite-ed25519-small-order-a',
  'neg-composite-ed25519-noncanonical-s',
  'neg-composite-ed25519-noncanonical-r',
]

// Section 8.1 values copied from private/standardization/04-examples/sizes.json.
const EXPECTED_SIZE_ROWS: SizeRow[] = [
  { alg: 'Ed25519', hops: 0, jsonBytes: 691, headerBytes: 922 },
  { alg: 'Ed25519', hops: 1, jsonBytes: 955, headerBytes: 1274 },
  { alg: 'Ed25519', hops: 3, jsonBytes: 1485, headerBytes: 1980 },
  { alg: 'Ed25519', hops: 10, jsonBytes: 3341, headerBytes: 4455 },
  { alg: COMPOSITE, hops: 0, jsonBytes: 5113, headerBytes: 6818 },
  { alg: COMPOSITE, hops: 1, jsonBytes: 9789, headerBytes: 13052 },
  { alg: COMPOSITE, hops: 3, jsonBytes: 19143, headerBytes: 25524 },
  { alg: COMPOSITE, hops: 10, jsonBytes: 51883, headerBytes: 69178 },
  { alg: 'ML-DSA-87-ES384', hops: 0, jsonBytes: { min: 6793, max: 6921 }, headerBytes: { min: 9058, max: 9228 } },
  { alg: 'ML-DSA-87-ES384', hops: 1, jsonBytes: { min: 13151, max: 13407 }, headerBytes: { min: 17535, max: 17876 } },
  { alg: 'ML-DSA-87-ES384', hops: 3, jsonBytes: { min: 25869, max: 26381 }, headerBytes: { min: 34492, max: 35175 } },
  { alg: 'ML-DSA-87-ES384', hops: 10, jsonBytes: { min: 70383, max: 71791 }, headerBytes: { min: 93844, max: 95722 } },
]

function expectWithinRange(actual: number, expected: number | { min: number; max: number }): void {
  if (typeof expected === 'number') {
    expect(actual).toBe(expected)
    return
  }
  expect(actual).toBeGreaterThanOrEqual(expected.min)
  expect(actual).toBeLessThanOrEqual(expected.max)
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const bytes = new Uint8Array(parts.reduce((length, part) => length + part.length, 0))
  let offset = 0
  for (const part of parts) {
    bytes.set(part, offset)
    offset += part.length
  }
  return bytes
}

function rootMessage(token: HdpToken): Uint8Array {
  const payload = {
    hdp: token.hdp,
    header: token.header,
    principal: token.principal,
    scope: token.scope,
    chain: [],
  }
  return new TextEncoder().encode(canonicalizeFields(payload))
}

function compositeRootRepresentative(token: HdpToken): Uint8Array {
  const message = rootMessage(token)
  const label = new TextEncoder().encode('COMPSIG-MLDSA65-Ed25519-SHA512')
  const context = new TextEncoder().encode('hdp/0.2/root')
  return concatBytes(
    new TextEncoder().encode('CompositeAlgorithmSignatures2025'),
    label,
    new Uint8Array([context.length]),
    context,
    sha512(message),
  )
}

function littleEndianNumber(bytes: Uint8Array): bigint {
  return [...bytes].reduceRight((value, byte) => (value << 8n) | BigInt(byte), 0n)
}

function permissiveEdwardsEquationAccepts(
  signature: Uint8Array,
  message: Uint8Array,
  publicKey: Uint8Array,
): boolean {
  try {
    const encodedR = signature.subarray(0, 32)
    const encodedS = signature.subarray(32)
    const rPoint = ed.Point.fromBytes(encodedR, true)
    const aPoint = ed.Point.fromBytes(publicKey, true)
    const challenge = littleEndianNumber(sha512(concatBytes(encodedR, publicKey, message))) % ED25519_ORDER
    const scalar = littleEndianNumber(encodedS) % ED25519_ORDER
    const lhs = ed.Point.BASE.multiplyUnsafe(scalar)
    const rhs = rPoint.add(aPoint.multiplyUnsafe(challenge))
    return lhs.equals(rhs)
  } catch {
    return false
  }
}

function seedStartingAt(firstByte: number): Uint8Array {
  return Uint8Array.from({ length: 32 }, (_, index) => firstByte + index)
}

function compositeKey(seed: Uint8Array): { secretKey: Uint8Array; publicKey: Uint8Array } {
  const mldsa = ml_dsa65.keygen(seed)
  return {
    secretKey: concatBytes(seed, seed),
    publicKey: concatBytes(mldsa.publicKey, ed.getPublicKey(seed)),
  }
}

async function buildDraftExample(): Promise<{ token: HdpToken; publicKey: Uint8Array }> {
  const seed = seedStartingAt(1)
  const keys = compositeKey(seed)
  const unsigned = new TokenBuilder(SESSION_ID)
    .principal(PRINCIPAL)
    .scope(SCOPE)
    .alg(COMPOSITE)
    .fixed({ tokenId: TOKEN_ID, now: ISSUED_AT })
    .expiresInMs(EXPIRES_AT - ISSUED_AT)
    .build()
  const signature = await signRoot(unsigned, keys.secretKey, KID, COMPOSITE, { deterministic: true })
  const token = { ...unsigned, signature }

  vi.setSystemTime(ISSUED_AT + 60_000)
  const hop = {
    seq: 1,
    agent_id: 'analysis-agent-01',
    agent_type: 'sub-agent',
    timestamp: Date.now(),
    action_summary: 'Analyze the requested sales data.',
    parent_hop: 0,
  }
  const hopSignature = await signHop([hop], signature.value, keys.secretKey, COMPOSITE, { deterministic: true })
  return {
    token: { ...token, chain: [{ ...hop, hop_signature: hopSignature }] },
    publicKey: keys.publicKey,
  }
}

describe('post-quantum token vectors', () => {
  it('contains positive vectors, every failure row, and Ed25519 encoding edges', () => {
    const ids = (tokenVectors as unknown as { cases: VectorCase[] }).cases.map(({ id }) => id)
    expect(ids).toEqual(EXPECTED_VECTOR_IDS)
  })

  it.each((tokenVectors as unknown as { cases: VectorCase[] }).cases)('$id matches its pinned expectation', async (vector) => {
    const options = {
      policy: vector.policy,
      ...(vector.key ? {
        key: {
          alg: vector.key.alg as HdpAlg,
          publicKey: Buffer.from(vector.key.publicKey, 'base64url'),
          status: vector.key.status as TrustedKey['status'],
          ...(vector.key.kid === undefined ? {} : { kid: vector.key.kid }),
        },
      } : {}),
    }
    const result = await verifyToken(vector.token, options)

    if (vector.expect.valid) {
      expect(result).toEqual({ valid: true, algorithmClass: vector.expect.algorithmClass })
    } else {
      expect(result).toMatchObject({
        valid: false,
        failedStep: vector.expect.failedStep,
        error: { code: vector.expect.errorCode },
      })
    }
  })

  it('matches the draft -04 Section 8.1 size tables', () => {
    expect((sizeVectors as unknown as { sizes: SizeRow[] }).sizes).toEqual(EXPECTED_SIZE_ROWS)
  })

  it('computes the draft -04 Section 8.1 size rows from freshly built tokens', async () => {
    vi.useFakeTimers()
    try {
      vi.setSystemTime(ISSUED_AT)
      const generated = await generateArtifacts()
      expect(generated.sizes).toEqual(EXPECTED_SIZE_ROWS)

      const es384Cases = generated.cases.filter((vector) => vector.alg === 'ML-DSA-87-ES384')
      expect(es384Cases.map(({ id }) => id)).toEqual([
        'pos-ML-DSA-87-ES384-0',
        'pos-ML-DSA-87-ES384-1',
        'pos-ML-DSA-87-ES384-3',
      ])
      for (const vector of es384Cases) {
        const hops = Number(vector.id.split('-').at(-1))
        const expected = EXPECTED_SIZE_ROWS.find((row) => row.alg === 'ML-DSA-87-ES384' && row.hops === hops)!
        const canonical = canonicalizeFields(vector.token as unknown as Record<string, unknown>)
        const jsonBytes = Buffer.byteLength(canonical, 'utf8')
        const headerBytes = Buffer.from(canonical, 'utf8').toString('base64url').length
        expectWithinRange(jsonBytes, expected.jsonBytes)
        expectWithinRange(headerBytes, expected.headerBytes)
        expectWithinRange(
          Buffer.from(vector.token.signature.value, 'base64url').length,
          { min: 4635, max: 4731 },
        )
      }
    } finally {
      vi.useRealTimers()
    }
  })

  it.each([
    { id: 'neg-ed25519-small-order-a', alg: 'Ed25519', composite: false },
    { id: 'neg-ed25519-noncanonical-s', alg: 'Ed25519', composite: false },
    { id: 'neg-ed25519-noncanonical-r', alg: 'Ed25519', composite: false },
    { id: 'neg-composite-ed25519-small-order-a', alg: COMPOSITE, composite: true },
    { id: 'neg-composite-ed25519-noncanonical-s', alg: COMPOSITE, composite: true },
    { id: 'neg-composite-ed25519-noncanonical-r', alg: COMPOSITE, composite: true },
  ])('$id passes permissive Ed25519 verification and fails HDP strict verification', async ({ id, alg, composite }) => {
    const cases = (tokenVectors as unknown as { cases: VectorCase[] }).cases
    const vector = cases.find(({ id: candidate }) => candidate === id)
    if (!vector) {
      expect(vector).toBeDefined()
      return
    }

    const publicKey = Buffer.from(vector.key!.publicKey, 'base64url')
    const signature = Buffer.from(vector.token.signature.value, 'base64url')
    const edPublicKey = composite ? publicKey.subarray(1952) : publicKey
    const edSignature = composite ? signature.subarray(ML_DSA_65_SIGNATURE_LENGTH) : signature
    const message = composite
      ? compositeRootRepresentative(vector.token)
      : rootMessage(vector.token)

    const encodedR = edSignature.subarray(0, 32)
    const scalarS = littleEndianNumber(edSignature.subarray(32))
    if (id.endsWith('small-order-a')) {
      expect(Array.from(edPublicKey)).toEqual(Array.from(ED25519_IDENTITY))
      expect(Array.from(encodedR)).toEqual(Array.from(ED25519_IDENTITY))
      expect(scalarS).toBe(0n)
    } else {
      ed.Point.fromBytes(edPublicKey, false)
      if (id.endsWith('noncanonical-s')) {
        ed.Point.fromBytes(encodedR, false)
        expect(scalarS).toBeGreaterThanOrEqual(ED25519_ORDER)
        expect(scalarS).toBeLessThan(2n ** 256n)
      } else {
        expect(scalarS).toBeLessThan(ED25519_ORDER)
        const encodedY = littleEndianNumber(encodedR) & (2n ** 255n - 1n)
        expect(encodedY).toBeGreaterThanOrEqual(ED25519_FIELD)
        expect(encodedY).toBeLessThan(2n ** 256n)
        expect(ed.Point.fromBytes(encodedR, true).equals(ed.Point.fromBytes(ED25519_IDENTITY, true))).toBe(true)
      }
    }
    // Noble ZIP215 accepts the small-order identity. For S+L and noncanonical R,
    // the explicit equation check handles the permissive encoding and scalar reduction.
    const zip215Accepted = ed.verify(edSignature, message, edPublicKey, { zip215: true })
    const equationAccepted = permissiveEdwardsEquationAccepts(edSignature, message, edPublicKey)
    if (id.endsWith('small-order-a')) expect(zip215Accepted).toBe(true)
    else expect(equationAccepted).toBe(true)
    const permissiveAccepted = zip215Accepted || equationAccepted
    expect(permissiveAccepted).toBe(true)
    expect(ed.verify(edSignature, message, edPublicKey, { zip215: false })).toBe(false)
    if (composite) {
      const labelBytes = new TextEncoder().encode('COMPSIG-MLDSA65-Ed25519-SHA512')
      expect(ml_dsa65.verify(
        signature.subarray(0, ML_DSA_65_SIGNATURE_LENGTH),
        compositeRootRepresentative(vector.token),
        publicKey.subarray(0, 1952),
        { context: labelBytes },
      )).toBe(true)
      expect(compositeVerify(
        COMPOSITE,
        publicKey,
        rootMessage(vector.token),
        'hdp/0.2/root',
        signature,
      )).toBe(false)
    }
    const key: TrustedKey = {
      kid: vector.key!.kid,
      alg: alg as HdpAlg,
      publicKey,
      status: vector.key!.status as TrustedKey['status'],
    }
    expect(await verifyToken(vector.token, { key, policy: 'transition' })).toMatchObject({
      valid: false,
      failedStep: 2,
      error: { code: 'SIGNATURE_INVALID' },
    })
  })

  it('uses the canonical identity point for the small-order Ed25519 key case', () => {
    const cases = (tokenVectors as unknown as { cases: VectorCase[] }).cases
    const edgeCase = cases.find(({ id }) => id === 'neg-ed25519-small-order-a')!
    const publicKey = [...Buffer.from(edgeCase.key!.publicKey, 'base64url')]

    expect(publicKey).toEqual(Array.from({ length: 32 }, (_, index) => index === 0 ? 1 : 0))
  })

  it('reproduces the draft -04 Appendix A version 0.2 example exactly', async () => {
    vi.useFakeTimers()
    try {
      vi.setSystemTime(ISSUED_AT)
      const { token, publicKey } = await buildDraftExample()
      const key: TrustedKey = {
        kid: KID,
        alg: COMPOSITE,
        publicKey,
        status: 'active',
      }

      expect(token).toEqual(draftExample.token)
      expect(await verifyToken(token, { key, policy: 'transition' }))
        .toEqual({ valid: true, algorithmClass: 'composite' })
      expect(await verifyToken(token, { key, policy: 'strict' }))
        .toEqual({ valid: true, algorithmClass: 'composite' })
    } finally {
      vi.useRealTimers()
    }
  })
})
