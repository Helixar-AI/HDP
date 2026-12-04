// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest'
import { extendChain } from '../../src/chain/extender.js'
import { canonicalizeFields } from '../../src/crypto/canonical.js'
import { compositeSign } from '../../src/crypto/composite.js'
import { generateKeyPair } from '../../src/crypto/keys.js'
import { encodeHeader, parseTokenJson } from '../../src/transport/http.js'
import { InMemoryTokenStore } from '../../src/transport/store.js'
import { contentAddressedReference, resolveToken, storeTokenByReference } from '../../src/transport/reference.js'
import { verifyToken } from '../../src/token/verifier.js'
import type { HdpToken } from '../../src/types/token.js'
import type { TrustedKey } from '../../src/crypto/algorithms.js'

const COMPOSITE = 'ML-DSA-65-Ed25519' as const
const SCOPE = {
  intent: 'transport a protected token',
  data_classification: 'confidential' as const,
  network_egress: false,
  persistence: false,
}

async function compositeToken() {
  const keys = await generateKeyPair(COMPOSITE)
  const now = Date.now()
  const unsigned = {
    hdp: '0.2' as const,
    header: {
      token_id: '550e8400-e29b-41d4-a716-446655440003',
      issued_at: now,
      expires_at: now + 60_000,
      session_id: 'transport-session',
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
    signature: { alg: COMPOSITE, kid: 'transport-key', value: Buffer.from(signature).toString('base64url') },
  } as HdpToken
  return { token, keys }
}

async function addHop(token: HdpToken, privateKey: Uint8Array): Promise<HdpToken> {
  return extendChain(token, {
    agent_id: `agent-${token.chain.length + 1}`,
    agent_type: 'sub-agent',
    action_summary: `recorded action ${token.chain.length + 1}`,
    parent_hop: token.chain.length,
  }, privateKey)
}

function trustedKey(publicKey: Uint8Array): TrustedKey {
  return { alg: COMPOSITE, publicKey, status: 'active', kid: 'transport-key' }
}

async function tenHopToken() {
  const created = await compositeToken()
  let token = created.token
  for (let i = 0; i < 10; i++) token = await addHop(token, created.keys.privateKey)
  return { token, keys: created.keys }
}

describe('post-quantum token transport', () => {
  it('pins canonical sha256 and sha384 references for a fixed token', () => {
    const token = {
      hdp: '0.1',
      header: {
        token_id: '550e8400-e29b-41d4-a716-446655440000',
        issued_at: 1000,
        expires_at: 2000,
        session_id: 's1',
        version: '0.1',
      },
      principal: { id: 'u', id_type: 'opaque' },
      scope: { intent: 'test', data_classification: 'public', network_egress: false, persistence: false },
      chain: [],
      signature: { alg: 'Ed25519', kid: 'k', value: 'A'.repeat(86) },
    } as HdpToken

    expect(contentAddressedReference(token))
      .toBe('sha256:LwNJ9S_VxjxgotCOu1Uu_O_5GgPyvN3rXRbgwI09U_4')
    expect(contentAddressedReference(token, 'sha384'))
      .toBe('sha384:20AGYr_jaEXU99iQp-YBlAlS91YRrjxqMFIXDjhSEktHMtcbO_5aCm2niley3sMV')
  })

  it('round-trips a ten-hop token through sha256 and sha384 content references', async () => {
    const { token, keys } = await tenHopToken()
    const store = new InMemoryTokenStore()
    let result: { sha256?: string; sha384?: string; token256?: HdpToken | null; token384?: HdpToken | null; error?: unknown } = {}
    try {
      result.sha256 = await storeTokenByReference(store, token, 'sha256')
      result.token256 = await resolveToken(store, result.sha256)
      result.sha384 = await storeTokenByReference(store, token, 'sha384')
      result.token384 = await resolveToken(store, result.sha384)
    } catch (error) {
      result.error = error
    }

    expect(result.error).toBeUndefined()
    expect(result.sha256).toMatch(/^sha256:[A-Za-z0-9_-]{43}$/)
    expect(result.sha384).toMatch(/^sha384:[A-Za-z0-9_-]{64}$/)
    expect(result.sha256).not.toBe(result.sha384)
    expect(result.token256).toEqual(token)
    expect(result.token384).toEqual(token)
    expect(await verifyToken(result.token256, { key: trustedKey(keys.publicKey) }))
      .toEqual({ valid: true, algorithmClass: 'composite' })
    expect(await verifyToken(result.token384, { key: trustedKey(keys.publicKey) }))
      .toEqual({ valid: true, algorithmClass: 'composite' })
  })

  it('accepts the same token as an application/hdp-token+json request body', async () => {
    const { token, keys } = await tenHopToken()
    const contentType = 'application/hdp-token+json'
    const body = JSON.stringify(token)
    let parsed: HdpToken | undefined
    let verified: Awaited<ReturnType<typeof verifyToken>> | undefined
    try {
      parsed = parseTokenJson(body)
      verified = await verifyToken(body, { key: trustedKey(keys.publicKey) })
    } catch {
      // Assertions below make a rejected body transport visible as a failed assertion.
    }

    expect(contentType).toBe('application/hdp-token+json')
    expect(parsed).toEqual(token)
    expect(verified).toEqual({ valid: true, algorithmClass: 'composite' })
  })

  it('exceeds 8192 bytes in an HDP-Token header value with one composite hop', async () => {
    const { token, keys } = await compositeToken()
    const oneHop = await addHop(token, keys.privateKey)
    const headerValue = encodeHeader(oneHop)

    expect(headerValue.length).toBeGreaterThan(8192)
  })
})
