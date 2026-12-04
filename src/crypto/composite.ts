// SPDX-License-Identifier: Apache-2.0

import * as ed from '@noble/ed25519'
import { p384 } from '@noble/curves/nist.js'
import { sha512 } from '@noble/hashes/sha2.js'
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { ALGORITHMS, type CompositeAlg } from './algorithms.js'

ed.hashes.sha512 = sha512

const PREFIX = new TextEncoder().encode('CompositeAlgorithmSignatures2025')
const ML_DSA_65_SIGNATURE_LENGTH = 3309
const ML_DSA_87_PUBLIC_KEY_LENGTH = 2592
const ML_DSA_87_SIGNATURE_LENGTH = 4627
const P384_PRIVATE_KEY_LENGTH = 64
const P384_EC_PRIVATE_KEY_PREFIX = Uint8Array.from([0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30])
const P384_EC_PRIVATE_KEY_PARAMETERS = Uint8Array.from([0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22])

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const result = new Uint8Array(parts.reduce((length, part) => length + part.length, 0))
  let offset = 0
  for (const part of parts) {
    result.set(part, offset)
    offset += part.length
  }
  return result
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false
  for (let index = 0; index < left.length; index += 1) {
    if (left[index] !== right[index]) return false
  }
  return true
}

function deserializeP384PrivateKey(encoded: Uint8Array): Uint8Array {
  if (encoded.length !== P384_PRIVATE_KEY_LENGTH
    || !equalBytes(encoded.subarray(0, P384_EC_PRIVATE_KEY_PREFIX.length), P384_EC_PRIVATE_KEY_PREFIX)
    || !equalBytes(encoded.subarray(55), P384_EC_PRIVATE_KEY_PARAMETERS)) {
    throw new Error('Invalid P-384 ECPrivateKey encoding')
  }
  const secretKey = encoded.subarray(7, 55)
  if (!p384.utils.isValidSecretKey(secretKey)) throw new Error('Invalid P-384 private key')
  return secretKey
}

function decodeP384Signature(der: Uint8Array, requireLowS: boolean): Uint8Array {
  const signature = p384.Signature.fromBytes(der, 'der')
  if (!equalBytes(signature.toBytes('der'), der)) {
    throw new Error('Non-minimal ECDSA DER signature')
  }
  if (requireLowS && signature.hasHighS()) throw new Error('High-S ECDSA signature')
  return signature.toBytes('compact')
}

function makeMessageRepresentative(
  message: Uint8Array,
  context: string,
  label: string,
): { representative: Uint8Array; contextBytes: Uint8Array; labelBytes: Uint8Array } {
  const contextBytes = new TextEncoder().encode(context)
  if (contextBytes.length > 255) {
    throw new Error('Composite context exceeds 255 bytes')
  }
  const labelBytes = new TextEncoder().encode(label)
  const contextLength = new Uint8Array([contextBytes.length])
  const representative = concatBytes(
    PREFIX,
    labelBytes,
    contextLength,
    contextBytes,
    sha512(message),
  )
  return { representative, contextBytes, labelBytes }
}

export function compositeSign(
  alg: CompositeAlg,
  secretKey: Uint8Array,
  message: Uint8Array,
  ctx: string,
  opts?: { deterministic?: boolean },
): Uint8Array {
  const info = ALGORITHMS[alg]
  const { representative, labelBytes } = makeMessageRepresentative(message, ctx, info.label!)

  if (alg === 'ML-DSA-87-ES384') {
    if (secretKey.length !== 32 + P384_PRIVATE_KEY_LENGTH) {
      throw new Error('Invalid ML-DSA-87-ES384 private key length')
    }
    const mldsaSeed = secretKey.subarray(0, 32)
    const tradSK = deserializeP384PrivateKey(secretKey.subarray(32))
    const { secretKey: mldsaSK } = ml_dsa87.keygen(mldsaSeed)
    const mldsaSig = opts?.deterministic
      ? ml_dsa87.sign(representative, mldsaSK, { context: labelBytes, extraEntropy: false })
      : ml_dsa87.sign(representative, mldsaSK, { context: labelBytes })
    const compactTradSig = p384.sign(representative, tradSK, {
      lowS: true,
      prehash: true,
      format: 'compact',
    })
    const tradSig = p384.Signature.fromBytes(compactTradSig, 'compact').toBytes('der')
    return concatBytes(mldsaSig, tradSig)
  }

  if (alg !== 'ML-DSA-65-Ed25519') throw new Error(`${alg} is not implemented`)
  if (secretKey.length !== 64) throw new Error('Invalid ML-DSA-65-Ed25519 private key length')

  const mldsaSeed = secretKey.slice(0, 32)
  const tradSK = secretKey.slice(32)
  const { secretKey: mldsaSK } = ml_dsa65.keygen(mldsaSeed)
  const mldsaSig = opts?.deterministic
    ? ml_dsa65.sign(representative, mldsaSK, { context: labelBytes, extraEntropy: false })
    : ml_dsa65.sign(representative, mldsaSK, { context: labelBytes })
  const tradSig = ed.sign(representative, tradSK)
  return concatBytes(mldsaSig, tradSig)
}

export function compositeVerify(
  alg: CompositeAlg,
  publicKey: Uint8Array,
  message: Uint8Array,
  ctx: string,
  signature: Uint8Array,
  opts?: { requireLowS?: boolean },
): boolean {
  try {
    if (publicKey.length !== ALGORITHMS[alg].publicKeyLength) return false
    const signatureLength = ALGORITHMS[alg].sigLength
    if (typeof signatureLength === 'number') {
      if (signature.length !== signatureLength) return false
    } else if (signature.length < signatureLength.min || signature.length > signatureLength.max) {
      return false
    }

    const { representative, labelBytes } = makeMessageRepresentative(
      message,
      ctx,
      ALGORITHMS[alg].label!,
    )

    if (alg === 'ML-DSA-87-ES384') {
      const mldsaPK = publicKey.subarray(0, ML_DSA_87_PUBLIC_KEY_LENGTH)
      const tradPK = publicKey.subarray(ML_DSA_87_PUBLIC_KEY_LENGTH)
      const mldsaSig = signature.subarray(0, ML_DSA_87_SIGNATURE_LENGTH)
      const derTradSig = signature.subarray(ML_DSA_87_SIGNATURE_LENGTH)
      const compactTradSig = decodeP384Signature(derTradSig, opts?.requireLowS === true)
      const mldsaValid = ml_dsa87.verify(mldsaSig, representative, mldsaPK, {
        context: labelBytes,
      })
      const tradValid = p384.verify(compactTradSig, representative, tradPK, {
        lowS: opts?.requireLowS === true,
        prehash: true,
        format: 'compact',
      })
      return mldsaValid && tradValid
    }

    if (alg !== 'ML-DSA-65-Ed25519') return false
    const mldsaPK = publicKey.subarray(0, 1952)
    const tradPK = publicKey.subarray(1952)
    const mldsaSig = signature.subarray(0, ML_DSA_65_SIGNATURE_LENGTH)
    const tradSig = signature.subarray(ML_DSA_65_SIGNATURE_LENGTH)

    const mldsaValid = ml_dsa65.verify(mldsaSig, representative, mldsaPK, {
      context: labelBytes,
    })
    const tradValid = ed.verify(tradSig, representative, tradPK, { zip215: false })
    return mldsaValid && tradValid
  } catch {
    return false
  }
}
