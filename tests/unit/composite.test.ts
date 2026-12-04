// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import * as ed from '@noble/ed25519'
import { sha512 } from '@noble/hashes/sha2.js'
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { ALGORITHMS, type CompositeAlg } from '../../src/crypto/algorithms.js'
import { compositeSign, compositeVerify } from '../../src/crypto/composite.js'
import { generateKeyPair } from '../../src/crypto/keys.js'

ed.hashes.sha512 = sha512

type KatVector = {
  alg: CompositeAlg
  tcId: string
  publicKey: string
  privateKey: string
  s: string
  sWithContext: string
}

type KatData = {
  source: { message: string; context: string }
  vectors: KatVector[]
}

type AcvpTest = {
  tgId: number
  parameterSet: 'ML-DSA-65' | 'ML-DSA-87'
  tcId: number
  pk: string
  message: string
  context: string
  signature: string
  testPassed: boolean
}

type AcvpData = {
  selection: {
    groups: Array<{
      tgId: number
      parameterSet: string
      testIds: number[]
      testCount: number
      passCount: number
      failCount: number
      emptyContextTestIds: number[]
    }>
  }
  tests: AcvpTest[]
}

const kat = JSON.parse(
  readFileSync(new URL('../vectors/pq/composite-kat.json', import.meta.url), 'utf8'),
) as KatData
const acvp = JSON.parse(
  readFileSync(new URL('../vectors/pq/fips204-sigver.json', import.meta.url), 'utf8'),
) as AcvpData
const kat65 = kat.vectors.find((vector) => vector.alg === 'ML-DSA-65-Ed25519')!
const message = new TextEncoder().encode(kat.source.message)
const context = kat.source.context

function fromBase64url(value: string): Uint8Array {
  return new Uint8Array(Buffer.from(value, 'base64url'))
}

function fromHex(value: string): Uint8Array {
  return new Uint8Array(Buffer.from(value, 'hex'))
}

describe('composite signatures', () => {
  it('registers the planned algorithms and leaves ML-DSA-87-ES384 unimplemented', () => {
    expect(ALGORITHMS['ML-DSA-65-Ed25519']).toMatchObject({
      class: 'composite',
      versions: ['0.2'],
      publicKeyLength: 1984,
      sigLength: 3373,
      implemented: true,
    })
    expect(ALGORITHMS['ML-DSA-87-ES384']).toMatchObject({
      class: 'composite',
      versions: ['0.2'],
      publicKeyLength: 2689,
      sigLength: { min: 4635, max: 4731 },
      implemented: false,
    })
  })

  it('RFC 10073 Appendix E: ML-DSA-65-Ed25519 s and sWithContext verify', () => {
    const publicKey = fromBase64url(kat65.publicKey)
    expect(
      compositeVerify('ML-DSA-65-Ed25519', publicKey, message, '', fromBase64url(kat65.s)),
    ).toBe(true)
    expect(
      compositeVerify(
        'ML-DSA-65-Ed25519',
        publicKey,
        message,
        context,
        fromBase64url(kat65.sWithContext),
      ),
    ).toBe(true)
    expect(
      compositeVerify(
        'ML-DSA-65-Ed25519',
        publicKey,
        message,
        '',
        fromBase64url(kat65.s),
        { requireLowS: true },
      ),
    ).toBe(true)
  })

  it('Appendix E: sign-then-verify with the KAT private key round-trips', () => {
    const signature = compositeSign(
      'ML-DSA-65-Ed25519',
      fromBase64url(kat65.privateKey),
      message,
      '',
      { deterministic: true },
    )
    expect(signature).toHaveLength(3373)
    expect(
      compositeVerify('ML-DSA-65-Ed25519', fromBase64url(kat65.publicKey), message, '', signature),
    ).toBe(true)
  })

  it('ML-DSA backend passes the FIPS 204 sigVer subset', () => {
    const backendCases = acvp.tests
    for (const group of acvp.selection.groups) {
      const groupTests = backendCases.filter((test) => test.tgId === group.tgId)
      expect(groupTests).toHaveLength(15)
      expect(groupTests.filter((test) => test.testPassed)).toHaveLength(3)
      expect(groupTests.filter((test) => !test.testPassed)).toHaveLength(12)
      expect(groupTests.map((test) => test.tcId)).toEqual(group.testIds)
      expect(groupTests.filter((test) => test.context === '').map((test) => test.tcId)).toEqual(
        group.emptyContextTestIds,
      )
    }

    for (const test of backendCases) {
      const backend = test.parameterSet === 'ML-DSA-65' ? ml_dsa65 : ml_dsa87
      const valid = backend.verify(
        fromHex(test.signature),
        fromHex(test.message),
        fromHex(test.pk),
        { context: fromHex(test.context) },
      )
      expect(valid, `group ${test.tgId}, case ${test.tcId}`).toBe(test.testPassed)
    }
  })

  it('tampered ML-DSA part fails', () => {
    const signature = fromBase64url(kat65.s)
    signature[0] ^= 1
    expect(
      compositeVerify('ML-DSA-65-Ed25519', fromBase64url(kat65.publicKey), message, '', signature),
    ).toBe(false)
  })

  it('tampered Ed25519 part fails', () => {
    const signature = fromBase64url(kat65.s)
    signature[signature.length - 1] ^= 1
    expect(
      compositeVerify('ML-DSA-65-Ed25519', fromBase64url(kat65.publicKey), message, '', signature),
    ).toBe(false)
  })

  it('ctx hdp/0.2/root does not verify as hdp/0.2/hop', () => {
    const publicKey = fromBase64url(kat65.publicKey)
    const signature = compositeSign(
      'ML-DSA-65-Ed25519',
      fromBase64url(kat65.privateKey),
      message,
      'hdp/0.2/root',
      { deterministic: true },
    )
    expect(
      compositeVerify('ML-DSA-65-Ed25519', publicKey, message, 'hdp/0.2/hop', signature),
    ).toBe(false)
  })

  it('wrong-length key or signature returns false', () => {
    const publicKey = fromBase64url(kat65.publicKey)
    const signature = fromBase64url(kat65.s)
    expect(
      compositeVerify('ML-DSA-65-Ed25519', publicKey.slice(1), message, '', signature),
    ).toBe(false)
    expect(
      compositeVerify('ML-DSA-65-Ed25519', publicKey, message, '', signature.slice(1)),
    ).toBe(false)
  })

  it('default compositeSign gives different bytes on two calls', () => {
    const secretKey = fromBase64url(kat65.privateKey)
    const first = compositeSign('ML-DSA-65-Ed25519', secretKey, message, '')
    const second = compositeSign('ML-DSA-65-Ed25519', secretKey, message, '')
    expect(first).not.toEqual(second)
  })

  it('deterministic compositeSign is repeatable', () => {
    const secretKey = fromBase64url(kat65.privateKey)
    const first = compositeSign('ML-DSA-65-Ed25519', secretKey, message, '', {
      deterministic: true,
    })
    const second = compositeSign('ML-DSA-65-Ed25519', secretKey, message, '', {
      deterministic: true,
    })
    expect(first).toEqual(second)
    expect(first).toHaveLength(3373)
    expect(first.slice(3309)).toEqual(fromBase64url(kat65.s).slice(3309))
    expect(
      compositeVerify('ML-DSA-65-Ed25519', fromBase64url(kat65.publicKey), message, '', first),
    ).toBe(true)
  })

  it('Ed25519 component rejects a non-canonical S', () => {
    const signature = fromBase64url(kat65.s)
    signature.set(
      fromHex('edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010'),
      signature.length - 32,
    )
    expect(
      compositeVerify('ML-DSA-65-Ed25519', fromBase64url(kat65.publicKey), message, '', signature),
    ).toBe(false)
  })

  it('generateKeyPair defaults to an Ed25519 key with the existing byte lengths', async () => {
    const keyPair = await generateKeyPair()
    expect(keyPair.alg).toBe('Ed25519')
    expect(keyPair.privateKey).toHaveLength(32)
    expect(keyPair.publicKey).toHaveLength(32)
  })

  it('generateKeyPair serializes ML-DSA-65-Ed25519 keys in component order and round-trips', async () => {
    const keyPair = await generateKeyPair('ML-DSA-65-Ed25519')
    expect(keyPair.alg).toBe('ML-DSA-65-Ed25519')
    expect(keyPair.privateKey).toHaveLength(64)
    expect(keyPair.publicKey).toHaveLength(1984)

    const mldsaSeed = keyPair.privateKey.subarray(0, 32)
    const edSecretKey = keyPair.privateKey.subarray(32)
    expect(mldsaSeed).toHaveLength(32)
    expect(edSecretKey).toHaveLength(32)

    const mldsaPublicKey = ml_dsa65.keygen(mldsaSeed).publicKey
    const edPublicKey = ed.getPublicKey(edSecretKey)
    const expectedPublicKey = new Uint8Array(mldsaPublicKey.length + edPublicKey.length)
    expectedPublicKey.set(mldsaPublicKey)
    expectedPublicKey.set(edPublicKey, mldsaPublicKey.length)
    expect(keyPair.publicKey).toEqual(expectedPublicKey)

    const signature = compositeSign(
      'ML-DSA-65-Ed25519',
      keyPair.privateKey,
      message,
      'hdp/0.2/root',
    )
    expect(
      compositeVerify(
        'ML-DSA-65-Ed25519',
        keyPair.publicKey,
        message,
        'hdp/0.2/root',
        signature,
      ),
    ).toBe(true)
  })

  it('ML-DSA-87-ES384 signing is not implemented and verification returns false', () => {
    expect(() => compositeSign('ML-DSA-87-ES384', new Uint8Array(), message, '')).toThrow(
      'not implemented',
    )
    expect(
      compositeVerify('ML-DSA-87-ES384', new Uint8Array(), message, '', new Uint8Array()),
    ).toBe(false)
  })
})
