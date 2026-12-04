// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest'
import { generateKeyPair } from '../../src/crypto/keys.js'
import { issueToken } from '../../src/token/issuer.js'
import { verifyToken } from '../../src/token/verifier.js'
import type { HdpToken } from '../../src/types/token.js'
import type { TrustedKey } from '../../src/crypto/algorithms.js'

const COMPOSITE = 'ML-DSA-65-Ed25519' as const
const SCOPE = {
  intent: 'perform a protected action',
  data_classification: 'confidential' as const,
  network_egress: false,
  persistence: false,
}

async function issueClassical(privateKey: Uint8Array, kid: string): Promise<HdpToken> {
  return issueToken({
    sessionId: 'downgrade-session',
    principal: { id: 'principal', id_type: 'opaque' },
    scope: SCOPE,
    signingKey: privateKey,
    keyId: kid,
  })
}

function key(alg: TrustedKey['alg'], publicKey: Uint8Array, status: TrustedKey['status'], kid: string): TrustedKey {
  return { alg, publicKey, status, kid }
}

describe('post-quantum downgrade resistance', () => {
  it('transition rejects a retired 0.1 issuer key while legacy still verifies it', async () => {
    const retired = await generateKeyPair('Ed25519')
    const token = await issueClassical(retired.privateKey, 'legacy-issuer-key')
    const trustedKey = key('Ed25519', retired.publicKey, 'retired', 'legacy-issuer-key')

    expect(await verifyToken(token, { key: trustedKey, policy: 'transition' }))
      .toMatchObject({ valid: false, failedStep: 2, error: { code: 'ALGORITHM_NOT_ACCEPTED' } })
    expect(await verifyToken(token, { key: trustedKey, policy: 'legacy' }))
      .toEqual({ valid: true, algorithmClass: 'classical' })
  })

  it('a composite issuer key cannot be used to accept a token signed by its Ed25519 component', async () => {
    const composite = await generateKeyPair(COMPOSITE)
    const forged = await issueClassical(composite.privateKey.slice(32), 'composite-only-issuer')
    const trustedKey = key(COMPOSITE, composite.publicKey, 'active', 'composite-only-issuer')

    expect(await verifyToken(forged, { key: trustedKey, policy: 'transition' }))
      .toMatchObject({ valid: false, failedStep: 2, error: { code: 'KEY_ALGORITHM_MISMATCH' } })
  })

  it('a forged 0.1 token cannot select a composite trusted key by repeating its kid', async () => {
    const attacker = await generateKeyPair('Ed25519')
    const composite = await generateKeyPair(COMPOSITE)
    const forged = await issueClassical(attacker.privateKey, 'issuer-composite-key')
    const trustedKey = key(COMPOSITE, composite.publicKey, 'active', 'issuer-composite-key')

    expect(await verifyToken(forged, { key: trustedKey }))
      .toMatchObject({ valid: false, failedStep: 2, error: { code: 'KEY_ALGORITHM_MISMATCH' } })
  })

  it('rejects ambiguous or missing trust inputs at step 2', async () => {
    const issuer = await generateKeyPair('Ed25519')
    const token = await issueClassical(issuer.privateKey, 'trust-input-key')
    const trustedKey = key('Ed25519', issuer.publicKey, 'active', 'trust-input-key')

    const missing = await verifyToken(token, {})
    const ambiguous = await verifyToken(token, { publicKey: issuer.publicKey, key: trustedKey })
    expect(missing).toMatchObject({ valid: false, failedStep: 2, error: { code: 'KEY_ALGORITHM_MISMATCH' } })
    expect(ambiguous).toMatchObject({ valid: false, failedStep: 2, error: { code: 'KEY_ALGORITHM_MISMATCH' } })
  })
})
