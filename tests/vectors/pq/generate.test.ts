// SPDX-License-Identifier: Apache-2.0
import { mkdir, writeFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import * as ed from '@noble/ed25519'
import { sha512 } from '@noble/hashes/sha2.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { describe, expect, it, vi } from 'vitest'
import { ALGORITHMS, type HdpAlg } from '../../../src/crypto/algorithms.js'
import { canonicalizeFields } from '../../../src/crypto/canonical.js'
import { signHop, signRoot } from '../../../src/crypto/sign.js'
import { TokenBuilder } from '../../../src/token/builder.js'
import type { HopRecord } from '../../../src/types/chain.js'
import type { HdpToken } from '../../../src/types/token.js'

ed.hashes.sha512 = sha512

const COMPOSITE = 'ML-DSA-65-Ed25519' as const
const ES384 = 'ML-DSA-87-ES384' as const
const TOKEN_ID = '550e8400-e29b-41d4-a716-446655440204'
const ISSUED_AT = Date.parse('2026-12-04T12:00:00.000Z')
const EXPIRES_AT = Date.parse('2026-12-05T12:00:00.000Z')
const SESSION_ID = 'sess-20261204-pq01'
const COMPOSITE_KID = 'alice-signing-key-v2'
const ED25519_KID = 'alice-signing-key-v1'
const HOP_COUNTS = [0, 1, 3, 10] as const
const POSITIVE_COUNTS = [0, 1, 3] as const
const COMPONENT_SEED = Uint8Array.from({ length: 32 }, (_, index) => index + 1)
const ED25519_SIZE_SEED = Uint8Array.from({ length: 32 }, (_, index) => index + 0x21)
const LIBRARY_VERSIONS = {
  '@noble/ed25519': '3.0.1',
  '@noble/hashes': '2.4.0',
  '@noble/post-quantum': '0.7.1',
  'json-canonicalize': '2.0.0',
}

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

type KeyMaterial = { alg: HdpAlg; secretKey: Uint8Array; publicKey: Uint8Array; kid: string }
type Expected =
  | { valid: true; algorithmClass: 'classical' | 'composite' }
  | { valid: false; failedStep: number; errorCode: string }
type VectorCase = {
  id: string
  alg: string
  hdp: string
  token: HdpToken
  key?: { alg: string; publicKey: string; status: 'active' | 'retired'; kid?: string }
  policy: 'legacy' | 'transition' | 'strict'
  expect: Expected
}
type SizeValue = number | { min: number; max: number }
type SizeRow = { alg: string; hops: number; jsonBytes: SizeValue; headerBytes: SizeValue }

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const bytes = new Uint8Array(parts.reduce((length, part) => length + part.length, 0))
  let offset = 0
  for (const part of parts) {
    bytes.set(part, offset)
    offset += part.length
  }
  return bytes
}

function b64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url')
}

function fixtureKey(alg: HdpAlg): KeyMaterial {
  if (alg === 'Ed25519') {
    return {
      alg,
      secretKey: ED25519_SIZE_SEED,
      publicKey: ed.getPublicKey(ED25519_SIZE_SEED),
      kid: ED25519_KID,
    }
  }
  if (alg === COMPOSITE) {
    const mldsa = ml_dsa65.keygen(COMPONENT_SEED)
    return {
      alg,
      secretKey: concatBytes(COMPONENT_SEED, COMPONENT_SEED),
      publicKey: concatBytes(mldsa.publicKey, ed.getPublicKey(COMPONENT_SEED)),
      kid: COMPOSITE_KID,
    }
  }
  throw new Error(`No fixed key fixture for ${alg}`)
}

function unsignedToken(alg: HdpAlg, scope = SCOPE) {
  return new TokenBuilder(SESSION_ID)
    .principal({ ...PRINCIPAL })
    .scope({ ...scope })
    .alg(alg)
    .fixed({ tokenId: TOKEN_ID, now: ISSUED_AT })
    .expiresInMs(EXPIRES_AT - ISSUED_AT)
    .build()
}

async function signedToken(key: KeyMaterial, scope = SCOPE): Promise<HdpToken> {
  const unsigned = unsignedToken(key.alg, scope)
  const signature = await signRoot(unsigned, key.secretKey, key.kid, key.alg, { deterministic: true })
  return { ...unsigned, signature }
}

function unsignedHop(seq: number) {
  vi.setSystemTime(ISSUED_AT + seq * 60_000)
  return {
    seq,
    agent_id: `analysis-agent-${String(seq).padStart(2, '0')}`,
    agent_type: 'sub-agent',
    timestamp: Date.now(),
    action_summary: 'Analyze the requested sales data.',
    parent_hop: seq - 1,
  }
}

async function appendHop(token: HdpToken, key: KeyMaterial): Promise<HdpToken> {
  const hop = unsignedHop(token.chain.length + 1)
  const signingPayload = [...token.chain, hop] as HopRecord[]
  const hopSignature = await signHop(
    signingPayload,
    token.signature.value,
    key.secretKey,
    key.alg,
    { deterministic: true },
  )
  return { ...token, chain: [...token.chain, { ...hop, hop_signature: hopSignature }] }
}

async function snapshots(key: KeyMaterial): Promise<Map<number, HdpToken>> {
  let token = await signedToken(key)
  const results = new Map<number, HdpToken>([[0, token]])
  for (let count = 1; count <= 10; count += 1) {
    token = await appendHop(token, key)
    if ((HOP_COUNTS as readonly number[]).includes(count)) results.set(count, token)
  }
  return results
}

function serializedSize(token: HdpToken): { jsonBytes: number; headerBytes: number } {
  const canonical = canonicalizeFields(token as unknown as Record<string, unknown>)
  const jsonBytes = Buffer.byteLength(canonical, 'utf8')
  const headerBytes = Buffer.from(canonical, 'utf8').toString('base64url').length
  return { jsonBytes, headerBytes }
}

function vectorCase(
  id: string,
  token: HdpToken,
  key: KeyMaterial | undefined,
  expect: Expected,
  policy: VectorCase['policy'] = 'transition',
): VectorCase {
  return {
    id,
    alg: token.signature.alg,
    hdp: token.hdp,
    token,
    ...(key === undefined ? {} : {
      key: {
        alg: key.alg,
        publicKey: b64url(key.publicKey),
        status: 'active' as const,
        kid: key.kid,
      },
    }),
    policy,
    expect,
  }
}

function alteredSignature(value: string, byteIndex = 0): string {
  const signature = Buffer.from(value, 'base64url')
  signature[byteIndex] ^= 1
  return signature.toString('base64url')
}

function sizeRows(snapshotsByAlg: Map<HdpAlg, Map<number, HdpToken>>): SizeRow[] {
  const rows: SizeRow[] = []
  for (const alg of ['Ed25519', COMPOSITE] as const) {
    for (const hops of HOP_COUNTS) {
      const measured = serializedSize(snapshotsByAlg.get(alg)!.get(hops)!)
      rows.push({ alg, hops, jsonBytes: measured.jsonBytes, headerBytes: measured.headerBytes })
    }
  }

  const low = computedEs384Sizes(4635)
  const high = computedEs384Sizes(4731)
  for (const hops of HOP_COUNTS) {
    rows.push({
      alg: ES384,
      hops,
      jsonBytes: { min: low.get(hops)!.jsonBytes, max: high.get(hops)!.jsonBytes },
      headerBytes: { min: low.get(hops)!.headerBytes, max: high.get(hops)!.headerBytes },
    })
  }
  return rows
}

function computedEs384Sizes(signatureBytes: number): Map<number, { jsonBytes: number; headerBytes: number }> {
  const keyId = COMPOSITE_KID
  const encodedLength = Math.ceil((signatureBytes * 4) / 3)
  const value = 'A'.repeat(encodedLength)
  const unsigned = unsignedToken(ES384)
  let token = {
    ...unsigned,
    signature: { kid: keyId, alg: ES384, value },
  } as unknown as HdpToken
  const result = new Map<number, { jsonBytes: number; headerBytes: number }>([[0, serializedSize(token)]])
  for (let count = 1; count <= 10; count += 1) {
    const hop = unsignedHop(count)
    token = { ...token, chain: [...token.chain, { ...hop, hop_signature: value }] }
    if ((HOP_COUNTS as readonly number[]).includes(count)) result.set(count, serializedSize(token))
  }
  return result
}

async function buildNegativeCases(
  edKey: KeyMaterial,
  edSnapshots: Map<number, HdpToken>,
  compositeSnapshots: Map<number, HdpToken>,
): Promise<VectorCase[]> {
  const edZero = edSnapshots.get(0)!
  const edOne = edSnapshots.get(1)!
  const compositeZero = compositeSnapshots.get(0)!
  const shortSignature = {
    ...edZero,
    signature: { ...edZero.signature, value: edZero.signature.value.slice(1) },
  } as HdpToken
  const unsupportedVersion = {
    ...edZero,
    hdp: '9.9',
    header: { ...edZero.header, version: '9.9' },
  } as unknown as HdpToken
  const versionMismatch = {
    ...edZero,
    header: { ...edZero.header, version: '0.2' },
  }
  const algorithmVersionMismatch = {
    ...edZero,
    hdp: '0.2',
    header: { ...edZero.header, version: '0.2' },
  } as unknown as HdpToken
  const unregisteredAlgorithm = {
    ...edZero,
    signature: { ...edZero.signature, alg: 'HS256' },
  } as unknown as HdpToken
  const algorithmNotImplemented = {
    ...compositeZero,
    signature: { kid: 'unimplemented-key', alg: ES384, value: 'A'.repeat(6180) },
  } as unknown as HdpToken
  const es384Key = {
    alg: ES384,
    secretKey: new Uint8Array(0),
    publicKey: new Uint8Array(ALGORITHMS[ES384].publicKeyLength),
    kid: 'unimplemented-key',
  }
  const rootSignatureFailure = {
    ...edZero,
    signature: { ...edZero.signature, value: alteredSignature(edZero.signature.value) },
  }
  const hopStructureFailure = {
    ...edOne,
    chain: [{ ...edOne.chain[0], seq: 2 }],
  }
  const hopSignatureFailure = {
    ...edOne,
    chain: [{ ...edOne.chain[0], hop_signature: alteredSignature(edOne.chain[0].hop_signature) }],
  }
  const smallOrderPublicKey = new Uint8Array(32)
  smallOrderPublicKey[0] = 1
  const smallOrderKey = { ...edKey, publicKey: smallOrderPublicKey }
  const noncanonicalSBytes = Buffer.from(edZero.signature.value, 'base64url')
  noncanonicalSBytes.fill(0xff, 32)
  const noncanonicalS = {
    ...edZero,
    signature: { ...edZero.signature, value: b64url(noncanonicalSBytes) },
  }
  const noncanonicalRBytes = Buffer.from(edZero.signature.value, 'base64url')
  noncanonicalRBytes.fill(0xff, 0, 32)
  const noncanonicalR = {
    ...edZero,
    signature: { ...edZero.signature, value: b64url(noncanonicalRBytes) },
  }

  let maxHopsExceeded = await signedToken(edKey, { ...SCOPE, max_hops: 1 })
  maxHopsExceeded = await appendHop(maxHopsExceeded, edKey)
  maxHopsExceeded = await appendHop(maxHopsExceeded, edKey)

  return [
    vectorCase('neg-schema-invalid', shortSignature, edKey, {
      valid: false, failedStep: 0, errorCode: 'SCHEMA_INVALID',
    }),
    vectorCase('neg-unsupported-version', unsupportedVersion, edKey, {
      valid: false, failedStep: 1, errorCode: 'UNSUPPORTED_VERSION',
    }),
    vectorCase('neg-version-mismatch', versionMismatch, edKey, {
      valid: false, failedStep: 1, errorCode: 'VERSION_MISMATCH',
    }),
    vectorCase('neg-algorithm-version-mismatch', algorithmVersionMismatch, edKey, {
      valid: false, failedStep: 1, errorCode: 'ALGORITHM_VERSION_MISMATCH',
    }),
    vectorCase('neg-unregistered-algorithm', unregisteredAlgorithm, edKey, {
      valid: false, failedStep: 2, errorCode: 'SIGNATURE_INVALID',
    }),
    vectorCase('neg-no-trusted-key', edZero, undefined, {
      valid: false, failedStep: 2, errorCode: 'KEY_ALGORITHM_MISMATCH',
    }),
    vectorCase('neg-key-algorithm-mismatch', compositeZero, edKey, {
      valid: false, failedStep: 2, errorCode: 'KEY_ALGORITHM_MISMATCH',
    }),
    vectorCase('neg-algorithm-not-implemented', algorithmNotImplemented, es384Key, {
      valid: false, failedStep: 2, errorCode: 'ALGORITHM_NOT_ACCEPTED',
    }),
    vectorCase('neg-policy-rejection', edZero, edKey, {
      valid: false, failedStep: 2, errorCode: 'ALGORITHM_NOT_ACCEPTED',
    }, 'strict'),
    vectorCase('neg-root-signature-failure', rootSignatureFailure, edKey, {
      valid: false, failedStep: 2, errorCode: 'SIGNATURE_INVALID',
    }),
    vectorCase('neg-hop-structure-failure', hopStructureFailure, edKey, {
      valid: false, failedStep: 3, errorCode: 'CHAIN_INTEGRITY',
    }),
    vectorCase('neg-hop-signature-failure', hopSignatureFailure, edKey, {
      valid: false, failedStep: 4, errorCode: 'SIGNATURE_INVALID',
    }),
    vectorCase('neg-max-hops-exceeded', maxHopsExceeded, edKey, {
      valid: false, failedStep: 5, errorCode: 'MAX_HOPS_EXCEEDED',
    }),
    vectorCase('neg-ed25519-small-order-a', edZero, smallOrderKey, {
      valid: false, failedStep: 2, errorCode: 'SIGNATURE_INVALID',
    }),
    vectorCase('neg-ed25519-noncanonical-s', noncanonicalS, edKey, {
      valid: false, failedStep: 2, errorCode: 'SIGNATURE_INVALID',
    }),
    vectorCase('neg-ed25519-noncanonical-r', noncanonicalR, edKey, {
      valid: false, failedStep: 2, errorCode: 'SIGNATURE_INVALID',
    }),
  ]
}

async function generateArtifacts(outputDirectory: string): Promise<{ cases: VectorCase[]; sizes: SizeRow[] }> {
  const implemented = Object.values(ALGORITHMS).filter(({ implemented }) => implemented)
  const keys = new Map<HdpAlg, KeyMaterial>()
  const snapshotsByAlg = new Map<HdpAlg, Map<number, HdpToken>>()
  for (const { alg } of implemented) {
    const key = fixtureKey(alg)
    keys.set(alg, key)
    snapshotsByAlg.set(alg, await snapshots(key))
  }

  const edKey = keys.get('Ed25519')!
  const compositeKeyMaterial = keys.get(COMPOSITE)!
  const edSnapshots = snapshotsByAlg.get('Ed25519')!
  const compositeSnapshots = snapshotsByAlg.get(COMPOSITE)!
  const cases: VectorCase[] = []
  for (const { alg, class: algorithmClass } of implemented) {
    const byHop = snapshotsByAlg.get(alg)!
    const key = keys.get(alg)!
    for (const hops of POSITIVE_COUNTS) {
      cases.push(vectorCase(`pos-${alg}-${hops}`, byHop.get(hops)!, key, { valid: true, algorithmClass }))
    }
  }
  cases.push(...await buildNegativeCases(edKey, edSnapshots, compositeSnapshots))

  const sizes = sizeRows(snapshotsByAlg)
  const vectorFile = {
    license: 'Apache-2.0',
    generator: { libs: LIBRARY_VERSIONS },
    cases,
  }
  const sizeFile = { license: 'Apache-2.0', sizes }
  await mkdir(outputDirectory, { recursive: true })
  await writeFile(resolve(outputDirectory, 'hdp-02-tokens.json'), `${JSON.stringify(vectorFile, null, 2)}\n`, 'ascii')
  await writeFile(resolve(outputDirectory, 'sizes.json'), `${JSON.stringify(sizeFile, null, 2)}\n`, 'ascii')
  return { cases, sizes }
}

const enabled = process.env.REGEN_PQ_VECTORS === '1'

describe.skipIf(!enabled)('post-quantum vector generator', () => {
  it('writes fixed token vectors and Section 8.1 sizes', async () => {
    vi.useFakeTimers()
    try {
      vi.setSystemTime(ISSUED_AT)
      const outputDirectory = fileURLToPath(new URL('.', import.meta.url))
      const generated = await generateArtifacts(outputDirectory)
      expect(generated.cases).toHaveLength(22)
      expect(generated.sizes).toHaveLength(12)
    } finally {
      vi.useRealTimers()
    }
  })
})
