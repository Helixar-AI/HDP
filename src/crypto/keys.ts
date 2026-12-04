import { randomBytes } from 'node:crypto'
import * as ed from '@noble/ed25519'
import { sha512 } from '@noble/hashes/sha2.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import type { HdpAlg } from './algorithms.js'

// @noble/ed25519 v3 requires setting the hash for sync methods
ed.hashes.sha512 = sha512

export interface KeyPair {
  alg: HdpAlg
  privateKey: Uint8Array
  publicKey: Uint8Array
}

function concatBytes(first: Uint8Array, second: Uint8Array): Uint8Array {
  const result = new Uint8Array(first.length + second.length)
  result.set(first)
  result.set(second, first.length)
  return result
}

export async function generateKeyPair(alg: HdpAlg = 'Ed25519'): Promise<KeyPair> {
  if (alg === 'Ed25519') {
    const { secretKey, publicKey } = await ed.keygenAsync()
    return { alg, privateKey: secretKey, publicKey }
  }

  if (alg === 'ML-DSA-65-Ed25519') {
    const mldsaSeed = new Uint8Array(randomBytes(32))
    const { publicKey: mldsaPK } = ml_dsa65.keygen(mldsaSeed)
    const { secretKey: tradSK, publicKey: tradPK } = await ed.keygenAsync()
    return {
      alg,
      privateKey: concatBytes(mldsaSeed, tradSK),
      publicKey: concatBytes(mldsaPK, tradPK),
    }
  }

  throw new Error(`${alg} is not implemented`)
}

export function exportPublicKey(publicKey: Uint8Array): string {
  return Buffer.from(publicKey).toString('base64url')
}

export function importPublicKey(b64url: string): Uint8Array {
  return new Uint8Array(Buffer.from(b64url, 'base64url'))
}

export function exportPrivateKey(privateKey: Uint8Array): string {
  return Buffer.from(privateKey).toString('base64url')
}

export function importPrivateKey(b64url: string): Uint8Array {
  return new Uint8Array(Buffer.from(b64url, 'base64url'))
}
