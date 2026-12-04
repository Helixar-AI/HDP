// SPDX-License-Identifier: Apache-2.0

import * as ed from '@noble/ed25519'
import { sha512 } from '@noble/hashes/sha2.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { ALGORITHMS, type CompositeAlg } from './algorithms.js'

ed.hashes.sha512 = sha512

const PREFIX = new TextEncoder().encode('CompositeAlgorithmSignatures2025')
const ML_DSA_65_SIGNATURE_LENGTH = 3309

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const result = new Uint8Array(parts.reduce((length, part) => length + part.length, 0))
  let offset = 0
  for (const part of parts) {
    result.set(part, offset)
    offset += part.length
  }
  return result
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
  if (alg !== 'ML-DSA-65-Ed25519') {
    throw new Error(`${alg} is not implemented`)
  }
  if (secretKey.length !== 64) {
    throw new Error('Invalid ML-DSA-65-Ed25519 private key length')
  }

  const info = ALGORITHMS[alg]
  const { representative, labelBytes } = makeMessageRepresentative(message, ctx, info.label!)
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
  void opts
  try {
    if (alg !== 'ML-DSA-65-Ed25519') return false
    if (publicKey.length !== ALGORITHMS[alg].publicKeyLength) return false
    if (signature.length !== ALGORITHMS[alg].sigLength) return false

    const { representative, labelBytes } = makeMessageRepresentative(
      message,
      ctx,
      ALGORITHMS[alg].label!,
    )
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
