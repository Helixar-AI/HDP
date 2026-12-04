// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { verifyToken } from '../../src/token/verifier.js'
import type { HdpAlg, TrustedKey } from '../../src/crypto/algorithms.js'

type PythonSignedVector = {
  id: string
  token: Parameters<typeof verifyToken>[0]
  key: { alg: string; publicKey: string; status: 'active' | 'retired'; kid?: string }
  policy: 'legacy' | 'transition' | 'strict'
  algorithmClass: 'classical' | 'composite'
}

const vectorData = JSON.parse(
  readFileSync(new URL('../vectors/pq/py-signed.json', import.meta.url), 'utf8'),
) as { tokens: PythonSignedVector[] }

describe('Python signing interoperability', () => {
  it('verifies every Python-signed token and hop', async () => {
    expect(vectorData.tokens).toHaveLength(3)
    for (const vector of vectorData.tokens) {
      const key: TrustedKey = {
        alg: vector.key.alg as HdpAlg,
        publicKey: Buffer.from(vector.key.publicKey, 'base64url'),
        status: vector.key.status,
        ...(vector.key.kid === undefined ? {} : { kid: vector.key.kid }),
      }
      expect(await verifyToken(vector.token, { key, policy: vector.policy })).toEqual({
        valid: true,
        algorithmClass: vector.algorithmClass,
      })
    }
  })
})
