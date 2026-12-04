import * as ed from '@noble/ed25519'
import { sha512 } from '@noble/hashes/sha2.js'
import { canonicalizeFields } from './canonical.js'
import { ALGORITHMS, type CompositeAlg, type TrustedKey } from './algorithms.js'
import { compositeVerify } from './composite.js'
import { validateToken } from '../schema/validator.js'
import type { HdpSignature, UnsignedToken } from '../types/token.js'
import type { HopRecord } from '../types/chain.js'

function normalizeTrustedKey(trusted: Uint8Array | TrustedKey): TrustedKey {
  return trusted instanceof Uint8Array
    ? { alg: 'Ed25519', publicKey: trusted, status: 'active' }
    : trusted
}

export function isCanonicalBase64url(value: string): boolean {
  return Buffer.from(value, 'base64url').toString('base64url') === value
}

// @noble/ed25519 v3 requires setting the hash for sync methods
ed.hashes.sha512 = sha512

export async function verifyRoot(
  token: Record<string, unknown>,
  signature: HdpSignature,
  trusted: Uint8Array | TrustedKey,
): Promise<boolean> {
  try {
    const key = normalizeTrustedKey(trusted)
    const info = ALGORITHMS[key.alg]
    if (!info || !info.implemented || signature.alg !== key.alg) return false
    if (key.publicKey.length !== info.publicKeyLength) return false
    if (key.kid !== undefined && signature.kid !== key.kid) return false
    validateToken({ ...token, signature })
    if (!isCanonicalBase64url(signature.value)) return false
    const payload: UnsignedToken = {
      hdp: token.hdp as UnsignedToken['hdp'],
      header: token.header as UnsignedToken['header'],
      principal: token.principal as UnsignedToken['principal'],
      scope: token.scope as UnsignedToken['scope'],
      chain: [],
    }
    const canonical = canonicalizeFields(payload as any)
    const msgBytes = new TextEncoder().encode(canonical)
    const sigBytes = Buffer.from(signature.value, 'base64url')
    if (key.alg === 'Ed25519') {
      return await ed.verifyAsync(sigBytes, msgBytes, key.publicKey, { zip215: false })
    }
    return compositeVerify(key.alg as CompositeAlg, key.publicKey, msgBytes, 'hdp/0.2/root', sigBytes, {
      requireLowS: true,
    })
  } catch {
    return false
  }
}

export async function verifyHop(
  cumulativeChain: HopRecord[],
  rootSigValue: string,
  hopSignature: string,
  trusted: Uint8Array | TrustedKey,
): Promise<boolean> {
  try {
    const key = normalizeTrustedKey(trusted)
    const info = ALGORITHMS[key.alg]
    if (!info || !info.implemented || key.publicKey.length !== info.publicKeyLength) return false
    if (!isCanonicalBase64url(hopSignature)) return false
    const payload = [rootSigValue, ...cumulativeChain]
    const canonical = canonicalizeFields(payload as any)
    const msgBytes = new TextEncoder().encode(canonical)
    const sigBytes = Buffer.from(hopSignature, 'base64url')
    if (key.alg === 'Ed25519') {
      return await ed.verifyAsync(sigBytes, msgBytes, key.publicKey, { zip215: false })
    }
    return compositeVerify(key.alg as CompositeAlg, key.publicKey, msgBytes, 'hdp/0.2/hop', sigBytes, {
      requireLowS: true,
    })
  } catch {
    return false
  }
}
