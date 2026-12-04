// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest'
import { canonicalizeFields } from '../../src/crypto/canonical.js'
import { compositeSign } from '../../src/crypto/composite.js'
import { generateKeyPair } from '../../src/crypto/keys.js'
import { extendChain } from '../../src/chain/extender.js'
import { TokenBuilder } from '../../src/token/builder.js'
import { verifyPrincipalChain } from '../../src/token/multi-principal.js'
import { issueToken } from '../../src/token/issuer.js'
import { issueSupersedingToken } from '../../src/token/reauth.js'
import { auditToken, verifyToken } from '../../src/token/verifier.js'
import type { HdpToken } from '../../src/types/token.js'
import type { TrustedKey } from '../../src/crypto/algorithms.js'

const COMPOSITE = 'ML-DSA-65-Ed25519' as const
const SCOPE = {
  intent: 'verify a token',
  data_classification: 'internal' as const,
  network_egress: false,
  persistence: false,
}

function expectFailure(
  result: Awaited<ReturnType<typeof verifyToken>>,
  failedStep: number,
  code: string,
): void {
  expect(result).toMatchObject({ valid: false, failedStep, error: { code } })
}

async function classicalToken(kid = 'ed-key') {
  const keys = await generateKeyPair('Ed25519')
  const token = await issueToken({
    sessionId: 'pq-session',
    principal: { id: 'principal', id_type: 'opaque' },
    scope: SCOPE,
    signingKey: keys.privateKey,
    keyId: kid,
  })
  return { token, keys }
}

async function compositeToken(kid = 'composite-key') {
  const keys = await generateKeyPair(COMPOSITE)
  const now = Date.now()
  const unsigned = {
    hdp: '0.2' as const,
    header: {
      token_id: '550e8400-e29b-41d4-a716-446655440000',
      issued_at: now,
      expires_at: now + 60_000,
      session_id: 'pq-session',
      version: '0.2',
    },
    principal: { id: 'principal', id_type: 'opaque' as const },
    scope: { ...SCOPE },
    chain: [] as HdpToken['chain'],
  }
  const message = new TextEncoder().encode(canonicalizeFields(unsigned as any))
  const signature = compositeSign(COMPOSITE, keys.privateKey, message, 'hdp/0.2/root')
  const token = {
    ...unsigned,
    signature: { alg: COMPOSITE, kid, value: Buffer.from(signature).toString('base64url') },
  } as HdpToken
  return { token, keys }
}

async function addCompositeHop(token: HdpToken, privateKey: Uint8Array, action: string): Promise<HdpToken> {
  const hop = {
    seq: token.chain.length + 1,
    agent_id: `agent-${token.chain.length + 1}`,
    agent_type: 'sub-agent' as const,
    timestamp: token.header.issued_at + (token.chain.length + 1) * 1000,
    action_summary: action,
    parent_hop: token.chain.length,
  }
  const message = new TextEncoder().encode(canonicalizeFields([
    token.signature.value,
    ...token.chain,
    hop,
  ] as any))
  const signature = compositeSign(COMPOSITE, privateKey, message, 'hdp/0.2/hop')
  return {
    ...token,
    chain: [...token.chain, { ...hop, hop_signature: Buffer.from(signature).toString('base64url') }],
  }
}

function flipSignatureByte(value: string, byteIndex: number): string {
  const bytes = Buffer.from(value, 'base64url')
  bytes[byteIndex] ^= 1
  return bytes.toString('base64url')
}

function changeUnusedTrailingBits(value: string): string {
  const decodedLength = Buffer.from(value, 'base64url').length
  const unusedBits = decodedLength % 3 === 1 ? 4 : decodedLength % 3 === 2 ? 2 : 0
  if (unusedBits === 0) throw new Error('signature has no unused trailing bits')
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
  const mask = (1 << unusedBits) - 1
  const lastIndex = alphabet.indexOf(value[value.length - 1])
  const replacementIndex = (lastIndex & ~mask) | ((lastIndex + 1) & mask)
  return `${value.slice(0, -1)}${alphabet[replacementIndex]}`
}

function trusted(keys: { alg: TrustedKey['alg']; publicKey: Uint8Array }, status: TrustedKey['status'] = 'active', kid?: string): TrustedKey {
  return { ...keys, status, ...(kid === undefined ? {} : { kid }) }
}

describe('post-quantum token verification', () => {
  it.each(['0.1', '0.2'] as const)(
    'rejects a root signature with noncanonical trailing bits in version %s at step 0',
    async (version) => {
      const { token, keys } = version === '0.1' ? await classicalToken() : await compositeToken()
      const malformed = {
        ...token,
        signature: { ...token.signature, value: changeUnusedTrailingBits(token.signature.value) },
      }

      expectFailure(await verifyToken(malformed, { key: trusted(keys) }), 0, 'SCHEMA_INVALID')
    },
  )

  it.each(['0.1', '0.2'] as const)(
    'rejects a hop signature with noncanonical trailing bits in version %s at step 0',
    async (version) => {
      const { token, keys } = version === '0.1' ? await classicalToken() : await compositeToken()
      const withHop = await extendChain(token, {
        agent_id: 'canonicality-agent',
        agent_type: 'sub-agent',
        action_summary: 'recorded action',
        parent_hop: 0,
      }, keys.privateKey)
      const malformed = {
        ...withHop,
        chain: withHop.chain.map((hop, index) => index === 0
          ? { ...hop, hop_signature: changeUnusedTrailingBits(hop.hop_signature) }
          : hop),
      }

      expectFailure(await verifyToken(malformed, { key: trusted(keys) }), 0, 'SCHEMA_INVALID')
    },
  )

  it('rejects registered algorithm and version confusion at step 1', async () => {
    const ed = await classicalToken()
    const composite = await compositeToken()
    const hdp02Ed = {
      ...ed.token,
      hdp: '0.2',
      header: { ...ed.token.header, version: '0.2' },
    }
    const hdp01Composite = {
      ...composite.token,
      hdp: '0.1',
      header: { ...composite.token.header, version: '0.1' },
    }
    const versionMismatch = {
      ...composite.token,
      header: { ...composite.token.header, version: '0.1' },
    }

    expectFailure(await verifyToken(hdp02Ed, { publicKey: ed.keys.publicKey }), 1, 'ALGORITHM_VERSION_MISMATCH')
    expectFailure(await verifyToken(hdp01Composite, { publicKey: composite.keys.publicKey }), 1, 'ALGORITHM_VERSION_MISMATCH')
    expectFailure(await verifyToken(versionMismatch, { publicKey: composite.keys.publicKey }), 1, 'VERSION_MISMATCH')
  })

  it('rejects a forged 0.1 token when the trusted key is composite', async () => {
    const forged = await classicalToken('issuer-composite-key')
    const composite = await compositeToken('issuer-composite-key')

    expectFailure(await verifyToken(forged.token, { key: trusted({ alg: COMPOSITE, publicKey: composite.keys.publicKey }, 'active', 'issuer-composite-key') }), 2, 'KEY_ALGORITHM_MISMATCH')
  })

  it('rejects a 0.1 token signed by a composite key classical component', async () => {
    const composite = await compositeToken('issuer-composite-key')
    const forged = await issueToken({
      sessionId: 'pq-session',
      principal: { id: 'principal', id_type: 'opaque' },
      scope: SCOPE,
      signingKey: composite.keys.privateKey.slice(32),
      keyId: 'issuer-composite-key',
    })

    expectFailure(await verifyToken(forged, { key: trusted({ alg: COMPOSITE, publicKey: composite.keys.publicKey }, 'active', 'issuer-composite-key') }), 2, 'KEY_ALGORITHM_MISMATCH')
  })

  it('rejects a forged 0.1 token under transition when the issuer Ed25519 key is retired', async () => {
    const retiredIssuerKey = await classicalToken('retired-ed-key')
    const key = trusted({ alg: 'Ed25519', publicKey: retiredIssuerKey.keys.publicKey }, 'retired', 'retired-ed-key')

    expectFailure(await verifyToken(retiredIssuerKey.token, { key, policy: 'transition' }), 2, 'ALGORITHM_NOT_ACCEPTED')
  })

  it('rejects a kid mismatch with a kid-bearing trusted key', async () => {
    const issued = await classicalToken('token-key')
    const key = trusted({ alg: 'Ed25519', publicKey: issued.keys.publicKey }, 'active', 'different-key')

    expectFailure(await verifyToken(issued.token, { key }), 2, 'KEY_ALGORITHM_MISMATCH')
  })

  it('applies the three policies to classical and composite keys', async () => {
    const classical = await classicalToken('policy-ed')
    const activeEd = trusted({ alg: 'Ed25519', publicKey: classical.keys.publicKey }, 'active', 'policy-ed')
    const retiredEd = trusted({ alg: 'Ed25519', publicKey: classical.keys.publicKey }, 'retired', 'policy-ed')
    expect(await verifyToken(classical.token, { key: activeEd, policy: 'transition' }))
      .toEqual({ valid: true, algorithmClass: 'classical' })
    expectFailure(await verifyToken(classical.token, { key: activeEd, policy: 'strict' }), 2, 'ALGORITHM_NOT_ACCEPTED')
    expectFailure(await verifyToken(classical.token, { key: retiredEd, policy: 'transition' }), 2, 'ALGORITHM_NOT_ACCEPTED')
    expect(await verifyToken(classical.token, { key: retiredEd, policy: 'legacy' }))
      .toEqual({ valid: true, algorithmClass: 'classical' })

    const composite = await compositeToken('policy-composite')
    for (const status of ['active', 'retired'] as const) {
      const key = trusted({ alg: COMPOSITE, publicKey: composite.keys.publicKey }, status, 'policy-composite')
      for (const policy of ['legacy', 'transition', 'strict'] as const) {
        expect(await verifyToken(composite.token, { key, policy }))
          .toEqual({ valid: true, algorithmClass: 'composite' })
      }
    }
  })

  it('rejects an 86-character hop signature on a composite token at step 0', async () => {
    const composite = await compositeToken()
    const malformed = {
      ...composite.token,
      chain: [{
        seq: 1,
        agent_id: 'agent-1',
        agent_type: 'sub-agent',
        timestamp: composite.token.header.issued_at,
        action_summary: 'action',
        parent_hop: 0,
        hop_signature: 'A'.repeat(86),
      }],
    }

    expectFailure(await verifyToken(malformed, { key: trusted({ alg: COMPOSITE, publicKey: composite.keys.publicKey }) }), 0, 'SCHEMA_INVALID')
  })

  it('rejects a hop re-signed under another composite key at step 4', async () => {
    const root = await compositeToken('root-key')
    const other = await compositeToken('other-key')
    const signedByOther = await addCompositeHop(root.token, other.keys.privateKey, 'action')

    expectFailure(await verifyToken(signedByOther, { key: trusted({ alg: COMPOSITE, publicKey: root.keys.publicKey }, 'active', 'root-key') }), 4, 'SIGNATURE_INVALID')
  })

  it('rejects tampering in either root component at step 2', async () => {
    const composite = await compositeToken()
    const mldsaTampered = {
      ...composite.token,
      signature: { ...composite.token.signature, value: flipSignatureByte(composite.token.signature.value, 0) },
    }
    const edOffset = 3309
    const edTampered = {
      ...composite.token,
      signature: { ...composite.token.signature, value: flipSignatureByte(composite.token.signature.value, edOffset) },
    }
    const key = trusted({ alg: COMPOSITE, publicKey: composite.keys.publicKey })

    expectFailure(await verifyToken(mldsaTampered, { key }), 2, 'SIGNATURE_INVALID')
    expectFailure(await verifyToken(edTampered, { key }), 2, 'SIGNATURE_INVALID')
  })

  it('rejects tampering in either component of hop 2 at step 4', async () => {
    const composite = await compositeToken()
    const first = await addCompositeHop(composite.token, composite.keys.privateKey, 'first')
    const second = await addCompositeHop(first, composite.keys.privateKey, 'second')
    const mldsaTampered = {
      ...second,
      chain: second.chain.map((hop, index) => index === 1
        ? { ...hop, hop_signature: flipSignatureByte(hop.hop_signature, 0) }
        : hop),
    }
    const edTampered = {
      ...second,
      chain: second.chain.map((hop, index) => index === 1
        ? { ...hop, hop_signature: flipSignatureByte(hop.hop_signature, 3309) }
        : hop),
    }
    const key = trusted({ alg: COMPOSITE, publicKey: composite.keys.publicKey })

    expectFailure(await verifyToken(mldsaTampered, { key }), 4, 'SIGNATURE_INVALID')
    expectFailure(await verifyToken(edTampered, { key }), 4, 'SIGNATURE_INVALID')
  })

  it('rejects short and padded composite signatures at step 0', async () => {
    const composite = await compositeToken()
    const short = {
      ...composite.token,
      signature: { ...composite.token.signature, value: composite.token.signature.value.slice(1) },
    }
    const padded = {
      ...composite.token,
      signature: { ...composite.token.signature, value: `${composite.token.signature.value}=` },
    }
    const key = trusted({ alg: COMPOSITE, publicKey: composite.keys.publicKey })

    expectFailure(await verifyToken(short, { key }), 0, 'SCHEMA_INVALID')
    expectFailure(await verifyToken(padded, { key }), 0, 'SCHEMA_INVALID')
  })

  it('never throws for negative verification inputs', async () => {
    const issued = await classicalToken()
    const composite = await compositeToken()
    const compositeTampered = {
      ...composite.token,
      signature: {
        ...composite.token.signature,
        value: flipSignatureByte(composite.token.signature.value, 0),
      },
    }
    const unknownAlgorithm = {
      ...issued.token,
      signature: { ...issued.token.signature, alg: 'HS256' },
    }
    const unsupportedVersion = {
      ...issued.token,
      hdp: '9.9',
      header: { ...issued.token.header, version: '9.9' },
    }
    const registeredWrongVersion = {
      ...issued.token,
      hdp: '0.2',
      header: { ...issued.token.header, version: '0.2' },
    }
    const unimplemented = {
      hdp: '0.2',
      header: { ...issued.token.header, version: '0.2' },
      principal: issued.token.principal,
      scope: issued.token.scope,
      chain: [],
      signature: { alg: 'ML-DSA-87-ES384', kid: 'unimplemented', value: 'A'.repeat(6180) },
    }
    const tamperedHop = await addCompositeHop(composite.token, composite.keys.privateKey, 'hop')
    tamperedHop.chain[0].hop_signature = flipSignatureByte(tamperedHop.chain[0].hop_signature, 0)
    const retired = trusted({ alg: 'Ed25519', publicKey: issued.keys.publicKey }, 'retired', issued.token.signature.kid)
    const negativeInputs: Array<[unknown, any]> = [
      [null, { publicKey: issued.keys.publicKey }],
      [unknownAlgorithm, { publicKey: issued.keys.publicKey }],
      [issued.token, {}],
      [issued.token, { key: () => undefined }],
      [{ ...issued.token, hdp: 'bad' }, { publicKey: issued.keys.publicKey }],
      [unsupportedVersion, { publicKey: issued.keys.publicKey }],
      [registeredWrongVersion, { publicKey: issued.keys.publicKey }],
      [unimplemented, {}],
      [compositeTampered, { key: trusted({ alg: COMPOSITE, publicKey: composite.keys.publicKey }) }],
      [issued.token, { key: { alg: 'Ed25519', publicKey: new Uint8Array(31), status: 'active' } }],
      [issued.token, { key: retired, policy: 'transition' }],
      [tamperedHop, { key: trusted({ alg: COMPOSITE, publicKey: composite.keys.publicKey }) }],
    ]
    const outcomes = await Promise.all(negativeInputs.map(async ([token, opts]) => {
      try {
        return await verifyToken(token, opts)
      } catch (error) {
        return error
      }
    }))

    expect(outcomes.every(outcome => !(outcome instanceof Error))).toBe(true)
  })

  it('keeps a superseding composite token at version 0.2', async () => {
    const composite = await compositeToken('reauth-key')
    let superseding: HdpToken | undefined
    try {
      superseding = await issueSupersedingToken({
        original: composite.token,
        signingKey: composite.keys.privateKey,
        keyId: 'reauth-key',
      })
    } catch {
      // The assertion below exposes whether composite reauthentication is implemented.
    }
    expect(superseding).toBeDefined()
    if (!superseding) return
    expect(superseding.hdp).toBe('0.2')
    expect(superseding.header.version).toBe('0.2')
    expect(superseding.signature.alg).toBe(COMPOSITE)
    expect(await verifyToken(superseding, { key: trusted({ alg: COMPOSITE, publicKey: composite.keys.publicKey }, 'active', 'reauth-key') }))
      .toEqual({ valid: true, algorithmClass: 'composite' })
  })

  it('passes policy through principal-chain verification', async () => {
    const issued = await classicalToken('principal-chain-key')
    const key = trusted({ alg: 'Ed25519', publicKey: issued.keys.publicKey }, 'retired', 'principal-chain-key')
    const result = await verifyPrincipalChain([
      { token: issued.token, key },
    ], { policy: 'legacy' })

    expect(result.valid).toBe(true)
    expect(result.results).toEqual([{ valid: true, algorithmClass: 'classical' }])
  })

  it('reports no key and resolver misses at step 2', async () => {
    const issued = await classicalToken()

    expectFailure(await verifyToken(issued.token, {}), 2, 'KEY_ALGORITHM_MISMATCH')
    expectFailure(await verifyToken(issued.token, { key: () => undefined }), 2, 'KEY_ALGORITHM_MISMATCH')
    expectFailure(await verifyToken(issued.token, {
      key: { alg: 'Ed25519', publicKey: new Uint8Array(31), status: 'active' },
    }), 2, 'KEY_ALGORITHM_MISMATCH')
  })

  it('rejects a registered algorithm that is not implemented before key lookup', async () => {
    const token = {
      hdp: '0.2',
      header: {
        token_id: '550e8400-e29b-41d4-a716-446655440001',
        issued_at: 1000,
        expires_at: 2000,
        session_id: 'pq-session',
        version: '0.2',
      },
      principal: { id: 'principal', id_type: 'opaque' },
      scope: SCOPE,
      chain: [],
      signature: { alg: 'ML-DSA-87-ES384', kid: 'unimplemented', value: 'A'.repeat(6180) },
    }

    expectFailure(await verifyToken(token, {}), 2, 'ALGORITHM_NOT_ACCEPTED')
  })

  it('accepts a composite token under strict policy when its key is retired', async () => {
    const composite = await compositeToken('strict-retired')
    const key = trusted({ alg: COMPOSITE, publicKey: composite.keys.publicKey }, 'retired', 'strict-retired')

    expect(await verifyToken(composite.token, { key, policy: 'strict' }))
      .toEqual({ valid: true, algorithmClass: 'composite' })
  })

  it('reports a registered signature algorithm during audit and keeps missing-key integrity unverified', async () => {
    const issued = await classicalToken()
    const report = await auditToken(issued.token)

    expect(report.integrity).toEqual({ status: 'unverified' })
    expect(report.signatureAlgorithm).toEqual({ alg: 'Ed25519', class: 'classical' })
  })

  it('reports policy rejection as unverified with the algorithm-not-accepted reason', async () => {
    const issued = await classicalToken('audit-policy-key')
    const report = await auditToken(issued.token, {
      key: trusted({ alg: 'Ed25519', publicKey: issued.keys.publicKey }, 'retired', 'audit-policy-key'),
      policy: 'transition',
    })

    expect(report.integrity).toEqual({ status: 'unverified', reason: 'algorithm_not_accepted' })
    expect(report.signatureAlgorithm).toEqual({ alg: 'Ed25519', class: 'classical' })
  })

  it('exposes builder algorithm and fixed hooks for vector fixtures', async () => {
    const builder = new TokenBuilder('fixed-session') as any
    const hasAlg = typeof builder.alg === 'function'
    const hasFixed = typeof builder.fixed === 'function'
    expect(hasAlg).toBe(true)
    expect(hasFixed).toBe(true)
    if (!hasAlg || !hasFixed) return

    const token = builder
      .principal({ id: 'principal', id_type: 'opaque' })
      .scope(SCOPE)
      .alg(COMPOSITE)
      .fixed({ tokenId: '550e8400-e29b-41d4-a716-446655440002', now: 5000 })
      .build()
    expect(token.hdp).toBe('0.2')
    expect(token.header.version).toBe('0.2')
    expect(token.header.token_id).toBe('550e8400-e29b-41d4-a716-446655440002')
    expect(token.header.issued_at).toBe(5000)
    expect(token.header.expires_at).toBe(5000 + 24 * 60 * 60 * 1000)
  })

  it('issues a composite token through the public issuer option', async () => {
    const keys = await generateKeyPair(COMPOSITE)
    let token: HdpToken | undefined
    try {
      token = await issueToken({
        sessionId: 'issue-composite',
        principal: { id: 'principal', id_type: 'opaque' },
        scope: SCOPE,
        signingKey: keys.privateKey,
        keyId: 'issue-composite-key',
        alg: COMPOSITE,
      } as any)
    } catch {
      // The assertion below keeps an unsupported issuer path visible as a failed assertion.
    }
    expect(token).toBeDefined()
    if (!token) return
    expect(token.signature.alg).toBe(COMPOSITE)
    expect(token.hdp).toBe('0.2')
  })
})
