// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest'
import { generateKeyPair } from '../../src/crypto/keys.js'
import { KeyRegistry } from '../../src/crypto/registry.js'

const COMPOSITE = 'ML-DSA-65-Ed25519' as const

describe('post-quantum KeyRegistry', () => {
  it('refuses a 1952-byte pure ML-DSA public key for the composite algorithm', () => {
    const registry = new KeyRegistry()

    expect(() => registry.register('pure-mldsa', new Uint8Array(1952), COMPOSITE))
      .toThrow('1984 bytes')
  })

  it('refuses a composite whose trailing Ed25519 bytes are already registered standalone', async () => {
    const composite = await generateKeyPair(COMPOSITE)
    const classicalPart = composite.publicKey.slice(1952)
    const registry = new KeyRegistry()
    registry.register('standalone-ed', classicalPart)

    expect(() => registry.register('composite', composite.publicKey, COMPOSITE))
      .toThrow('classical component')
    expect(registry.resolve('standalone-ed')).toEqual(classicalPart)
  })

  it('does not allow one kid to change algorithms or overwrite its existing entry', async () => {
    const classical = await generateKeyPair('Ed25519')
    const composite = await generateKeyPair(COMPOSITE)
    const registry = new KeyRegistry()
    registry.register('single-kid', classical.publicKey, 'Ed25519')

    expect(() => registry.register('single-kid', composite.publicKey, COMPOSITE))
      .toThrow('already registered with algorithm Ed25519')
    expect(registry.resolve('single-kid')).toEqual(classical.publicKey)
  })

  it('loads known Ed25519 and composite entries and reports unknown algorithms', async () => {
    const classical = await generateKeyPair('Ed25519')
    const composite = await generateKeyPair(COMPOSITE)
    const registry = new KeyRegistry()
    let loaded: unknown
    try {
      loaded = registry.loadWellKnown({
        keys: [
          { kid: 'ed-key', alg: 'Ed25519', pub: Buffer.from(classical.publicKey).toString('base64url') },
          { kid: 'pq-key', alg: COMPOSITE, pub: Buffer.from(composite.publicKey).toString('base64url') },
          { kid: 'future-key', alg: 'ML-DSA-99', pub: 'ignored' },
          { kid: 'constructor-key', alg: 'constructor', pub: Buffer.from(classical.publicKey).toString('base64url') },
          { kid: 'to-string-key', alg: 'toString', pub: Buffer.from(classical.publicKey).toString('base64url') },
        ],
      } as any)
    } catch {
      // The assertion below identifies an unsupported mixed-algorithm document.
    }

    expect(loaded).toEqual({ skipped: [
      { kid: 'future-key', alg: 'ML-DSA-99' },
      { kid: 'constructor-key', alg: 'constructor' },
      { kid: 'to-string-key', alg: 'toString' },
    ] })
    expect(registry.resolve('ed-key')).toEqual(classical.publicKey)
    expect(registry.resolveEntry?.('pq-key')).toMatchObject({
      kid: 'pq-key',
      alg: COMPOSITE,
      status: 'active',
    })
    expect(registry.exportWellKnown().keys.map(({ kid, alg }) => ({ kid, alg })))
      .toEqual([{ kid: 'ed-key', alg: 'Ed25519' }, { kid: 'pq-key', alg: COMPOSITE }])
  })
})
